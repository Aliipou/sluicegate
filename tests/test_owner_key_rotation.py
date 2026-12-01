"""Owner key rotation: delay plus mutual cancellation (THREAT_MODEL.md 7.5 item 1)."""
from __future__ import annotations

import pytest

from authgate.integrations.legitimacy import DecisionAuthority
from authgate.integrations.owner_key_rotation import (
    OwnerKeyRotation,
    RotationError,
    fingerprint,
    sign_cancel,
    sign_proposal,
)

OWNER_KEY = b"owner-key-0123456789abcd"
RECOVERY_KEY = b"recovery-key-0123456789a"
NEW_KEY = b"brand-new-owner-key-0123"
ATTACKER_KEY = b"attacker-chosen-key-0123"
HOUR = 3600.0


class Clock:
    def __init__(self) -> None:
        self.t = 5_000_000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def env():
    clock = Clock()
    owner = DecisionAuthority(OWNER_KEY, scope="ownership", clock=clock)
    recovery = DecisionAuthority(RECOVERY_KEY, scope="ownership", clock=clock)
    rot = OwnerKeyRotation(owner, recovery, owner_delay=24 * HOUR, recovery_delay=7 * 24 * HOUR,
                           clock=clock)
    return clock, owner, recovery, rot


def test_rotation_takes_effect_only_after_the_delay(env):
    clock, owner, _rec, rot = env
    rot.propose(NEW_KEY, sign_proposal(owner, "owner", NEW_KEY), by="owner")
    assert rot.owner_authority._key == OWNER_KEY
    clock.t += 24 * HOUR - 1
    assert rot.owner_authority._key == OWNER_KEY
    clock.t += 2
    assert rot.owner_authority._key == NEW_KEY
    assert rot.pending is None


def test_attack_thief_with_only_the_owner_key_is_cancelled_by_recovery(env):
    clock, owner, recovery, rot = env
    p = rot.propose(ATTACKER_KEY, sign_proposal(owner, "owner", ATTACKER_KEY), by="owner")
    clock.t += 3 * HOUR
    rot.cancel(sign_cancel(recovery, "recovery", p.new_fingerprint), by="recovery")
    clock.t += 30 * 24 * HOUR
    assert rot.owner_authority._key == OWNER_KEY and rot.pending is None


def test_attack_thief_with_only_the_recovery_key_is_cancelled_by_owner(env):
    clock, owner, recovery, rot = env
    p = rot.propose(ATTACKER_KEY, sign_proposal(recovery, "recovery", ATTACKER_KEY), by="recovery")
    assert p.effective_at - p.proposed_at == 7 * 24 * HOUR  # the slow path
    clock.t += 2 * 24 * HOUR
    rot.cancel(sign_cancel(owner, "owner", p.new_fingerprint), by="owner")
    clock.t += 30 * 24 * HOUR
    assert rot.owner_authority._key == OWNER_KEY


def test_lost_owner_key_is_recoverable_when_nobody_cancels(env):
    clock, _owner, recovery, rot = env
    rot.propose(NEW_KEY, sign_proposal(recovery, "recovery", NEW_KEY), by="recovery")
    clock.t += 7 * 24 * HOUR + 1
    assert rot.owner_authority._key == NEW_KEY


def test_cancel_after_the_rotation_took_effect_is_refused(env):
    clock, owner, recovery, rot = env
    p = rot.propose(NEW_KEY, sign_proposal(owner, "owner", NEW_KEY), by="owner")
    clock.t += 24 * HOUR + 1
    with pytest.raises(RotationError):
        rot.cancel(sign_cancel(recovery, "recovery", p.new_fingerprint), by="recovery")
    assert rot.owner_authority._key == NEW_KEY


def test_after_rotation_the_old_owner_key_no_longer_authorises(env):
    clock, owner, _rec, rot = env
    rot.propose(NEW_KEY, sign_proposal(owner, "owner", NEW_KEY), by="owner")
    clock.t += 24 * HOUR + 1
    stale = owner.sign(sign_proposal(owner, "owner", ATTACKER_KEY))  # old key signs again
    with pytest.raises(RotationError):
        rot.propose(ATTACKER_KEY, stale, by="owner")


def test_forged_wrong_key_wrong_target_and_replayed_requests_are_refused(env):
    clock, owner, recovery, rot = env
    # signed by the wrong key for the claimed role
    with pytest.raises(RotationError):
        rot.propose(NEW_KEY, sign_proposal(recovery, "owner", NEW_KEY), by="owner")
    # proposal approved for one key cannot rotate to another
    with pytest.raises(RotationError):
        rot.propose(ATTACKER_KEY, sign_proposal(owner, "owner", NEW_KEY), by="owner")
    # claiming the other role with this signer's decision
    with pytest.raises(RotationError):
        rot.propose(NEW_KEY, sign_proposal(owner, "owner", NEW_KEY), by="recovery")
    # replay of a spent proposal after it was cancelled
    good = sign_proposal(owner, "owner", NEW_KEY)
    p = rot.propose(NEW_KEY, good, by="owner")
    rot.cancel(sign_cancel(recovery, "recovery", p.new_fingerprint), by="recovery")
    with pytest.raises(RotationError):
        rot.propose(NEW_KEY, good, by="owner")
    # expired proposal
    old = sign_proposal(owner, "owner", NEW_KEY, ttl=10)
    clock.t += 100
    with pytest.raises(RotationError):
        rot.propose(NEW_KEY, old, by="owner")


def test_one_pending_rotation_and_bad_keys_and_bad_config(env):
    _clock, owner, recovery, rot = env
    rot.propose(NEW_KEY, sign_proposal(owner, "owner", NEW_KEY), by="owner")
    with pytest.raises(RotationError):  # a second proposal cannot supersede it
        rot.propose(ATTACKER_KEY, sign_proposal(recovery, "recovery", ATTACKER_KEY), by="recovery")
    with pytest.raises(RotationError):
        rot.cancel(sign_cancel(owner, "owner", fingerprint(ATTACKER_KEY)), by="owner")  # wrong target
    rot2 = OwnerKeyRotation(owner, recovery)
    with pytest.raises(RotationError):
        rot2.propose(b"short", sign_proposal(owner, "owner", b"short"), by="owner")
    with pytest.raises(RotationError):  # rotating to the current key is not a rotation
        rot2.propose(OWNER_KEY, sign_proposal(owner, "owner", OWNER_KEY), by="owner")
    with pytest.raises(ValueError):
        OwnerKeyRotation(owner, DecisionAuthority(OWNER_KEY, scope="ownership"))
    with pytest.raises(ValueError):
        OwnerKeyRotation(owner, recovery, owner_delay=100, recovery_delay=50)
    with pytest.raises(ValueError):
        OwnerKeyRotation(DecisionAuthority(OWNER_KEY), recovery)
