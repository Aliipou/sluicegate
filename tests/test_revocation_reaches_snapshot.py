"""An owner's revocation must reach a running verifier (THREAT_MODEL OWN-8).

FreedomVerifier freezes its registry by default. Before this change, revoking a
claim on the original registry left the verifier's snapshot untouched, so the
agent kept its authority until the verifier was rebuilt -- contradicting
ATK-005's "in a single-instance deployment, revocation is immediate".
Revocation now propagates into live snapshots; grants still do not.
"""
from __future__ import annotations

import gc

import pytest

from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import Action, FreedomVerifier


def _setup():
    alice = Entity("alice", AgentType.HUMAN)
    bot = Entity("bot", AgentType.MACHINE)
    sub = Entity("sub", AgentType.MACHINE)
    sales = Resource("sales", ResourceType.DATASET, scope="/d/sales/")
    notes = Resource("notes", ResourceType.DATASET, scope="/d/notes/")
    reg = OwnershipRegistry()
    reg.register_machine(bot, alice)
    reg.register_machine(sub, alice)
    for r in (sales, notes):
        reg.add_claim(RightsClaim(alice, r, can_read=True, can_delegate=True))
        reg.delegate(RightsClaim(bot, r, can_read=True, can_delegate=True), delegated_by=alice)
    reg.delegate(RightsClaim(sub, sales, can_read=True), delegated_by=bot)
    verifier = FreedomVerifier(reg)  # default freeze=True
    return reg, verifier, bot, sub, sales, notes


def _reads(verifier, actor, resource) -> bool:
    return verifier.verify(Action(f"read-{resource.name}", actor=actor,
                                  resources_read=[resource])).permitted


@pytest.mark.filterwarnings("ignore")
def test_revoke_all_reaches_default_verifier():
    reg, v, bot, _sub, sales, notes = _setup()
    assert _reads(v, bot, sales) and _reads(v, bot, notes)
    assert reg.revoke_all("bot") == 2
    assert not _reads(v, bot, sales)
    assert not _reads(v, bot, notes)


@pytest.mark.filterwarnings("ignore")
def test_revoke_on_resource_reaches_default_verifier_and_is_scoped():
    reg, v, bot, _sub, sales, notes = _setup()
    reg.revoke_on_resource("bot", "sales")
    assert not _reads(v, bot, sales)
    assert _reads(v, bot, notes)


@pytest.mark.filterwarnings("ignore")
def test_revoke_cascading_reaches_downstream_in_snapshot():
    reg, v, bot, sub, sales, _notes = _setup()
    assert _reads(v, sub, sales)
    reg.revoke_cascading("bot")
    assert not _reads(v, bot, sales)
    assert not _reads(v, sub, sales)


@pytest.mark.filterwarnings("ignore")
def test_grants_after_freeze_still_do_not_reach_snapshot():
    reg, v, _bot, _sub, _sales, _notes = _setup()
    alice = Entity("alice", AgentType.HUMAN)
    late = Entity("late", AgentType.MACHINE)
    extra = Resource("extra", ResourceType.DATASET, scope="/d/extra/")
    reg.register_machine(late, alice)
    reg.add_claim(RightsClaim(alice, extra, can_read=True, can_delegate=True))
    reg.delegate(RightsClaim(late, extra, can_read=True), delegated_by=alice)
    assert not _reads(v, late, extra)  # freeze still isolates additions


def test_snapshot_itself_stays_immutable():
    reg, v, *_ = _setup()
    with pytest.raises(RuntimeError):
        v.registry.revoke_all("bot")


def test_dead_snapshots_are_pruned():
    reg = OwnershipRegistry()
    snap = reg.freeze()
    assert len(reg._snapshots) == 1
    del snap
    gc.collect()
    reg.revoke_all("nobody")
    assert reg._snapshots == []
