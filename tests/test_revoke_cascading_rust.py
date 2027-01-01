"""D-24: the Rust registry's revoke_cascading must revoke delegated authority transitively.

Runs against the compiled Rust extension (authgate_kernel) directly; skipped when the
extension is not installed. On main before D-24 the cascade only revoked the named
holder (registry.rs:235-249, the worklist never grew), so carol and dave kept acting.
"""

from __future__ import annotations

import pytest

ak = pytest.importorskip("authgate_kernel")


def _chain():
    alice = ak.Entity("alice", ak.AgentType.HUMAN)
    bob = ak.Entity("bob", ak.AgentType.MACHINE)
    carol = ak.Entity("carol", ak.AgentType.MACHINE)
    dave = ak.Entity("dave", ak.AgentType.MACHINE)
    db = ak.Resource("db", ak.ResourceType.DATABASE_TABLE)
    reg = ak.OwnershipRegistry()
    reg.add_claim(ak.RightsClaim(alice, db, can_read=True, can_delegate=True))
    reg.delegate(ak.RightsClaim(bob, db, can_read=True, can_delegate=True), alice)
    reg.delegate(ak.RightsClaim(carol, db, can_read=True, can_delegate=True), bob)
    reg.delegate(ak.RightsClaim(dave, db, can_read=True), carol)
    return reg, (alice, bob, carol, dave), db


def test_revoke_cascading_revokes_every_downstream_delegate():
    reg, people, db = _chain()
    assert reg.can_act(people[3], db, "read")[0]
    revoked = reg.revoke_cascading("alice")
    assert revoked == 4
    for p in people:
        assert not reg.can_act(p, db, "read")[0], f"{p.name} still acts after cascading revocation"


def test_revoke_cascading_from_the_middle_keeps_upstream():
    reg, (alice, bob, carol, dave), db = _chain()
    assert reg.revoke_cascading("bob") == 3
    assert reg.can_act(alice, db, "read")[0]
    for p in (bob, carol, dave):
        assert not reg.can_act(p, db, "read")[0]
