"""Phase 0 audit of revocation propagation (THREAT_MODEL.md OWN-8).

Python registry: memory, performance and race behaviour of snapshot registration.
Rust PyO3 registry: same revocation-reaches-snapshots property as the Python kernel.
"""
from __future__ import annotations

import gc
import threading
import time

import pytest

from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry

pytestmark = pytest.mark.filterwarnings("ignore")

ALICE = Entity("alice", AgentType.HUMAN)
BOT = Entity("bot", AgentType.MACHINE)
BANK = Resource("bank", ResourceType.API_ENDPOINT, scope="/a/")


def _reg() -> OwnershipRegistry:
    reg = OwnershipRegistry()
    reg.register_machine(BOT, ALICE)
    reg.add_claim(RightsClaim(ALICE, BANK, can_read=True, can_write=True, can_delegate=True))
    reg.delegate(RightsClaim(BOT, BANK, can_read=True, can_write=True), delegated_by=ALICE)
    return reg


def test_revoke_with_many_live_snapshots_is_fast_and_reaches_all():
    reg = _reg()
    snaps = [reg.freeze() for _ in range(2000)]
    start = time.perf_counter()
    reg.revoke_all("bot")
    assert time.perf_counter() - start < 2.0
    assert not any(s.can_act(BOT, BANK, "write")[0] for s in snaps)


def test_dropped_snapshots_do_not_accumulate():
    reg = _reg()
    snaps = [reg.freeze() for _ in range(500)]
    del snaps
    gc.collect()
    reg.freeze()  # pruning happens on the next freeze
    assert len(reg._snapshots) <= 2


def test_freeze_revoke_race_never_leaves_a_permitting_snapshot():
    for _ in range(100):
        reg = _reg()
        out: list[OwnershipRegistry] = []

        def freezer(out=out, reg=reg):
            for _ in range(10):
                out.append(reg.freeze())

        threads = [threading.Thread(target=freezer) for _ in range(4)]
        for t in threads:
            t.start()
        reg.revoke_all("bot")
        for t in threads:
            t.join()
        assert not any(s.can_act(BOT, BANK, "write")[0] for s in out)


def test_grant_after_freeze_still_does_not_reach_the_snapshot():
    reg = _reg()
    reg.revoke_all("bot")
    snap = reg.freeze()
    reg.delegate(RightsClaim(BOT, BANK, can_read=True, can_write=True), delegated_by=ALICE)
    assert not snap.can_act(BOT, BANK, "write")[0]


def _rust():
    k = pytest.importorskip("authgate_kernel")
    a = k.Entity("alice", k.AgentType.HUMAN)
    b = k.Entity("bot", k.AgentType.MACHINE)
    r = k.Resource("bank", k.ResourceType.API_ENDPOINT, scope="/a/")
    reg = k.OwnershipRegistry()
    reg.register_machine(b, a)
    reg.add_claim(k.RightsClaim(a, r, can_read=True, can_write=True, can_delegate=True))
    reg.delegate(k.RightsClaim(b, r, can_read=True, can_write=True), delegated_by=a)
    action = k.Action("a1", actor=b, resources_write=[r])
    return k, reg, a, b, r, action


def test_rust_snapshot_sees_revocation():
    k, reg, _a, _b, _r, action = _rust()
    verifier = k.FreedomVerifier(reg.freeze())
    assert verifier.verify(action).permitted
    reg.revoke_all("bot")
    assert not verifier.verify(action).permitted


def test_rust_snapshot_of_snapshot_and_dropped_intermediate_see_revocation():
    k, reg, _a, _b, _r, action = _rust()
    nested = reg.freeze().freeze()  # intermediate snapshot is dropped immediately
    gc.collect()
    verifier = k.FreedomVerifier(nested)
    assert verifier.verify(action).permitted
    reg.revoke_all("bot")
    assert not verifier.verify(action).permitted


def test_rust_revoke_on_resource_and_cascading_reach_snapshots():
    k, reg, _a, b, r, action = _rust()
    snap1 = k.FreedomVerifier(reg.freeze())
    reg.revoke_on_resource("bot", "bank")
    assert not snap1.verify(action).permitted
    k2, reg2, _a2, _b2, _r2, action2 = _rust()
    snap2 = k2.FreedomVerifier(reg2.freeze())
    reg2.revoke_cascading("bot")
    assert not snap2.verify(action2).permitted


def test_rust_grant_after_freeze_does_not_reach_snapshot_and_snapshot_cannot_revoke():
    k, reg, a, b, r, action = _rust()
    reg.revoke_all("bot")
    verifier = k.FreedomVerifier(reg.freeze())
    reg.delegate(k.RightsClaim(b, r, can_read=True, can_write=True), delegated_by=a)
    assert not verifier.verify(action).permitted
    snap = reg.freeze()
    with pytest.raises(RuntimeError):
        snap.revoke_all("alice")


def test_rust_many_snapshots_race_with_revoke():
    k, reg, _a, _b, _r, action = _rust()
    out = []

    def freezer():
        for _ in range(20):
            out.append(k.FreedomVerifier(reg.freeze()))

    threads = [threading.Thread(target=freezer) for _ in range(4)]
    for t in threads:
        t.start()
    reg.revoke_all("bot")
    for t in threads:
        t.join()
    assert not any(v.verify(action).permitted for v in out)
