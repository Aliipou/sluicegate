"""D-20: the PyO3 module verifies through the v2 TCB CallGate, not the legacy claims engine.

Runs against the compiled extension (authgate_kernel); skipped if it is not installed.
On main before D-20 the module exported `verify_json` (legacy engine) and no gate entry.
"""

from __future__ import annotations

import json

import pytest

ak = pytest.importorskip("authgate_kernel")

# Encoding of the Ed25519 base point: a valid public key (no private key needed here).
_VALID_KEY = "58" + "66" * 31


def _request(**over):
    action = {
        "actor_id": "01" * 32,
        "resource_hash": "02" * 32,
        "required_rights": 1,
        "capability_proofs": [],
        "nonce": "00" * 16,
        "timestamp": 0,
        "min_epoch": 1,
        "binding_hash": "00" * 32,
    }
    req = {"root_key": _VALID_KEY, "now": 1000, "action": action}
    req.update(over)
    return json.dumps(req)


def test_gate_entry_is_exported_and_legacy_json_is_not():
    assert hasattr(ak, "gate_execute_json")
    assert not hasattr(ak, "verify_json"), "legacy claims-engine JSON entry still exported"


def test_gate_denies_and_signs():
    r = json.loads(ak.gate_execute_json(_request()))
    assert r["permitted"] is False
    assert r["reason"] == "canonical binding hash mismatch"
    assert r["timestamp"] == 1000
    assert len(r["signature"]) == 128 and r["signing_key"] == ak.kernel_pubkey()


def test_gate_rejects_requests_without_a_caller_clock():
    req = json.loads(_request())
    del req["now"]
    with pytest.raises(ValueError):
        ak.gate_execute_json(json.dumps(req))


def test_gate_rejects_malformed_bytes():
    with pytest.raises(ValueError):
        ak.gate_execute_json(_request(root_key="zz"))
