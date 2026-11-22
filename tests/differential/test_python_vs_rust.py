"""Differential tests: decision_os_min (Python control plane) vs the Rust TCB.

The Rust verdicts are read from fixtures/tcb_fixtures.json, which was produced by
running the REAL Rust ``CallGate::execute`` (see rust-gen/). The Python side is
exercised through its real classes (AuthorityGraph, *SpentStore).

IMPORTANT: decision_os_min does not implement the Rust capability-proof model
(no ed25519 chains, no resource hash, no epoch, no consent, no rights bitmask).
Only properties with a genuine analogue are compared (see README.md):
  * attenuation (rights subset)       -> AuthorityGraph.delegate / holds
  * expiry boundary / expiry ceiling  -> macaroon ``time <`` caveat
  * revocation of a delegator         -> AuthorityGraph.revoke
  * replay                            -> SpentStore.try_spend
Known divergences are PINNED (asserted exactly), so the suite is green while the
divergence is unchanged and goes red if either side changes behaviour.

Override the package location with env DOS_PKG_ROOT (dir containing decision_os_min/).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PKG_ROOT = Path(os.environ.get("DOS_PKG_ROOT", HERE.parents[2] / "dos-T11"))
if not (PKG_ROOT / "decision_os_min").is_dir():
    pytest.skip(f"decision_os_min not found under {PKG_ROOT}", allow_module_level=True)
sys.path.insert(0, str(PKG_ROOT))

from decision_os_min.attenuation import AttenuationError, AuthorityGraph  # noqa: E402
from decision_os_min.spentstore import FileSpentStore, InMemorySpentStore  # noqa: E402

FIX = json.loads((HERE / "fixtures" / "tcb_fixtures.json").read_text())
BY_NAME = {c["name"]: c for c in FIX["cases"]}
BASE = datetime(2030, 1, 1, tzinfo=UTC)
BITS = {"r": 1, "w": 2, "d": 4, "x": 8}


def tools_of(mask: int) -> list[str]:
    return [n for n, b in BITS.items() if mask & b]


def cases(cat: str):
    return [c for c in FIX["cases"] if c["category"] == cat]


def ts(n: int | str) -> datetime:
    return BASE + timedelta(seconds=int(n))


def test_fixture_integrity():
    # honest bundle permits, and fixture file is the expected size/shape
    assert BY_NAME["honest_chain2"]["expected"]["permit"] is True
    assert len(FIX["cases"]) == 366
    # consent trust anchor (finding R5 + self-signed consent): Rust denies consents whose grantor lacks root authority
    for n in ("consent_self_granted_by_actor", "consent_grantor_no_authority", "consent_grantor_authority_wrong_resource",
              "consent_grantor_authority_no_grant_right", "consent_grantor_authority_not_covering_rights",
              "consent_grantor_authority_expired", "consent_grantor_authority_not_rooted"):
        assert BY_NAME[n]["expected"]["permit"] is False, n
    for n in ("consent_required_valid", "consent_grantor_authority_ok", "consent_grantor_authority_via_delegation"):
        assert BY_NAME[n]["expected"]["permit"] is True, n
    assert len(cases("attenuation_sweep")) == 256


# --------------------------------------------------------------------------
# 1. Attenuation: Rust denies unless child.rights subset-of parent.rights.
# --------------------------------------------------------------------------
def _py_delegate_permit(pmask: int, cmask: int) -> tuple[bool, str]:
    """Python analogue of 'B presents authority covering C, delegated by A who holds P'."""
    g = AuthorityGraph(root_key=b"k" * 32)
    for t in tools_of(pmask):
        g.grant("A", f"tool:{t}")
    try:
        g.delegate("A", "B", tools_of(cmask), now=BASE)
    except AttenuationError as e:
        return False, f"AttenuationError: {e}"
    ok = all(g.holds("B", f"tool:{t}", now=BASE) for t in tools_of(cmask))
    return ok, "minted"


def test_attenuation_sweep_matches_rust_except_empty_child_and_delegate_right():
    sweep = cases("attenuation_sweep")
    empty_child, no_delegate_right = [], []
    for c in sweep:
        caps = c["action"]["capability_proofs"]
        parent, child = int(caps[0]["rights"]), int(caps[1]["rights"])
        rust = c["expected"]["permit"]
        # Rust ground truth: permit iff child is a subset of parent AND the parent holds RIGHT_DELEGATE (bit 4).
        assert rust == (child & ~parent == 0 and parent & 4 != 0), c["name"]
        py, why = _py_delegate_permit(parent, child)
        if py != rust:
            if child == 0 and rust is True and py is False:
                empty_child.append(c["name"])  # Rust: required_rights=0 is vacuously covered; Python refuses an empty delegation
            elif parent & 4 == 0 and child != 0 and rust is False and py is True:
                no_delegate_right.append(c["name"])  # D6: Python has no delegate-right concept
            else:
                raise AssertionError((c["name"], parent, child, rust, py, why))
    assert len(empty_child) == 8  # parents that hold the delegate right (and so permit an empty child in Rust)
    assert len(no_delegate_right) == 19  # non-empty subsets of the 8 parents WITHOUT the delegate right
    assert sum(1 for c in sweep if c["expected"]["permit"]) == 54  # was 81 before RIGHT_DELEGATE was enforced


def test_python_never_amplifies_beyond_parent():
    """Security invariant matching Rust INV-ATTENUATION, checked exhaustively:
    whatever the child asks for, B ends up holding nothing outside parent's set."""
    for pmask in range(16):
        for cmask in range(16):
            g = AuthorityGraph(root_key=b"k" * 32)
            for t in tools_of(pmask):
                g.grant("A", f"tool:{t}")
            try:
                g.delegate("A", "B", tools_of(cmask), now=BASE)
            except AttenuationError:
                pass
            for t, bit in BITS.items():
                if g.holds("B", f"tool:{t}", now=BASE):
                    assert pmask & bit, (pmask, cmask, t)


def test_python_overreach_is_clamped_not_rejected():
    """Rust DENIES a child that exceeds its parent (verify-time). Python MINTS the
    intersection (mint-time clamp). Both end with no excess authority, but the
    observable result differs: Python raises no error for over-asking."""
    rust = BY_NAME["atten_child_exceeds_parent"]["expected"]
    assert rust["permit"] is False and "attenuation violation" in rust["reason"]
    g = AuthorityGraph(root_key=b"k" * 32)
    g.grant("A", "tool:r")
    m = g.delegate("A", "B", ["r", "x"], now=BASE)  # no exception
    assert m.tool_set() == frozenset({"r"})
    assert not g.holds("B", "tool:x", now=BASE)


def test_delegate_right_enforced_by_rust_python_has_no_such_concept():
    """D6. Rust now REQUIRES RIGHT_DELEGATE of every parent (it did not before: finding R2).
    Python still lets any holder of a tool delegate it (macaroon-style, no delegate-right concept)."""
    r = BY_NAME["deleg_parent_lacks_delegate_right"]["expected"]
    assert r["permit"] is False and r["reason"] == "delegation chain parent lacks the delegate right"
    g = AuthorityGraph(root_key=b"k" * 32)
    g.grant("A", "tool:r")
    g.delegate("A", "B", ["r"], now=BASE)
    assert g.holds("B", "tool:r", now=BASE)  # divergence: Python permits, Rust denies


# --------------------------------------------------------------------------
# 2. Expiry boundary. Rust: expired iff expiry < now (expiry == now is VALID).
#    Python: expired iff now >= expiry (expiry == now is EXPIRED).
# --------------------------------------------------------------------------
def _py_holds_with_expiry(expiry: int, now: int) -> bool:
    g = AuthorityGraph(root_key=b"k" * 32)
    g.grant("root", "*")
    g.delegate("root", "B", ["r"], expires_at=ts(expiry), now=BASE - timedelta(seconds=1))
    return g.holds("B", "tool:r", now=ts(now))


def test_expiry_boundary_divergence():
    probe = [c for c in FIX["cases"] if c["category"] == "expiry"]
    assert len(probe) == 7
    boundary_div = []
    for c in probe:
        cap = c["action"]["capability_proofs"][0]
        expiry, now = int(cap["expiry"]), int(c["now"])
        rust = c["expected"]["permit"]
        assert rust == (expiry >= now), c["name"]
        py = _py_holds_with_expiry(expiry, now)
        if py != rust:
            boundary_div.append((c["name"], expiry, now, rust, py))
        else:
            assert py == (expiry > now)
    # exactly the expiry == now cases diverge (Rust permits, Python denies = stricter)
    assert {d[0] for d in boundary_div} == {"expiry_exp_equal_now", "now_1000_expiry_1000"}
    assert all(d[1] == d[2] and d[3] is True and d[4] is False for d in boundary_div)


# --------------------------------------------------------------------------
# 3. Intermediate expiry. FIXED in Rust (finding R1): every chain node must be unexpired. Python also clamps/refuses.
# --------------------------------------------------------------------------
def test_expired_parent_denied_in_both_layers():
    """FIXED in Rust (finding R1): an expired intermediate / root grant no longer authorises its children."""
    rust_3000 = BY_NAME["expiry_child_outlives_parent_now_3000"]
    caps = rust_3000["action"]["capability_proofs"]
    assert int(caps[0]["expiry"]) == 2000 and int(caps[1]["expiry"]) == 5000
    assert rust_3000["expected"] == {"permit": False, "reason": "delegation chain node has expired"}

    g = AuthorityGraph(root_key=b"k" * 32)
    g.grant("root", "*")
    g.delegate("root", "A", ["r"], expires_at=ts(2000), now=BASE)
    m = g.delegate("A", "B", ["r"], expires_at=ts(5000), now=BASE)
    assert m.expires_at() == ts(2000)  # clamped to the parent ceiling
    assert g.holds("B", "tool:r", now=ts(1000))
    assert not g.holds("B", "tool:r", now=ts(3000))  # Python: authority dies with parent expiry; Rust now agrees


def test_expired_parent_cannot_mint_in_either_layer():
    rust = BY_NAME["expiry_parent_expired_leaf_valid"]
    assert rust["expected"] == {"permit": False, "reason": "delegation chain node has expired"}  # parent exp 500 < now 1000
    g = AuthorityGraph(root_key=b"k" * 32)
    g.grant("root", "*")
    g.delegate("root", "A", ["r"], expires_at=ts(500), now=BASE)
    with pytest.raises(AttenuationError):
        g.delegate("A", "B", ["r"], now=ts(1000))


# --------------------------------------------------------------------------
# 4. Revocation of a delegator.
#    Rust: root-signed revocation of the parent in the bundle -> Deny.
#    Python: FIXED (finding D2) - revoke() now cascades: a delegation stays live only while its minter still
#    holds every tool it granted (decision-os-min branch fix/revoke-cascade). Both layers now deny.
# --------------------------------------------------------------------------
def test_revoking_delegator_cascades_in_python():
    assert BY_NAME["revoke_parent_root_signed"]["expected"] == {
        "permit": False,
        "reason": "capability has been explicitly revoked",
    }
    g = AuthorityGraph(root_key=b"k" * 32)
    g.grant("A", "tool:r")
    g.delegate("A", "B", ["r"], now=BASE)
    assert g.holds("B", "tool:r", now=BASE)
    g.revoke("A", "tool:r")
    assert not g.holds("A", "tool:r", now=BASE)  # delegator lost it ...
    # D2 fixed: ... and so does the delegate (it used to keep the authority: fail-open).
    assert not g.holds("B", "tool:r", now=BASE)


# --------------------------------------------------------------------------
# 5. Replay. Rust TCB is stateless: same sealed action twice -> Permit twice.
#    Python SpentStore is one-shot per token id.
# --------------------------------------------------------------------------
def test_replay_rust_stateless_python_one_shot():
    rp = BY_NAME["replay_identical_action_twice"]
    assert rp["expected"]["permit"] is True and rp["expected_second"]["permit"] is True
    nonce = rp["action"]["nonce"]
    with tempfile.TemporaryDirectory(dir=HERE) as d:  # not tmp_path: Windows %TEMP% pytest dir can be locked
        for store in (InMemorySpentStore(), FileSpentStore(Path(d) / "spent")):
            assert store.try_spend(f"nonce:{nonce}") is True
            assert store.try_spend(f"nonce:{nonce}") is False  # Python rejects the replay
            assert store.try_spend("nonce:other") is True


def test_different_nonce_is_distinct_action_in_both():
    # Rust: nonce is part of binding hash (unsealed_tamper_nonce denies);
    # Python: distinct ids spend independently.
    assert BY_NAME["unsealed_tamper_nonce"]["expected"]["permit"] is False
    s = InMemorySpentStore()
    assert s.try_spend("a") and s.try_spend("b") and not s.try_spend("a")


# --------------------------------------------------------------------------
# 6. Properties with NO Python equivalent: assert that fact, so a future
#    implementation of them in Python shows up as a failing (reviewable) test.
# --------------------------------------------------------------------------
def test_no_python_equivalent_for_epoch_resource_consent():
    import decision_os_min.attenuation as att

    src = Path(att.__file__).parent
    text = "\n".join(p.read_text(encoding="utf-8") for p in src.glob("*.py")).lower()
    assert "epoch" not in text, "Python grew an epoch concept: add differential cases"
    assert "consent" not in text, "Python grew a consent concept: add differential cases"
    assert "min_epoch" not in text
