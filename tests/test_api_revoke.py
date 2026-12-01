"""POST /revoke and the revoke-only deputy token (THREAT_MODEL.md section 7.5 item 2, OWN-8/OWN-12).

Before this the API had no revoke endpoint at all. Revocation only removes
authority, so a separate token that can revoke but never grant is safe to hand to
a deputy who acts when the owner is absent.
"""
from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("AUTHGATE_ADMIN_TOKEN", "test-admin-token")
os.environ.setdefault(
    "AUTHGATE_AUDIT_PATH",
    os.path.join(os.environ.get("TEMP", "/tmp"), "authgate-api-test-audit.jsonl"),
)

import authgate.api.app as appmod
from authgate.api.app import app
from authgate.kernel.registry import OwnershipRegistry

ADMIN = {"X-AuthGate-Admin": os.environ["AUTHGATE_ADMIN_TOKEN"]}
DEPUTY_TOKEN = "deputy-revoke-only-token"
DEPUTY = {"X-AuthGate-Revoke": DEPUTY_TOKEN}

BOT = {"name": "TestBot", "kind": "MACHINE", "identity_token": "bot-tok"}
ALICE = {"name": "Alice", "kind": "HUMAN", "identity_token": "alice-tok"}
GPU = {"name": "gpu-slot", "rtype": "compute_slot"}

client = TestClient(app)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    appmod._registry = OwnershipRegistry()
    appmod._metrics.clear()
    monkeypatch.setenv("AUTHGATE_REVOKE_TOKEN", DEPUTY_TOKEN)
    yield


def _grant():
    assert client.post("/machine", headers=ADMIN, json={"machine": BOT, "owner": ALICE}).status_code == 200
    assert client.post("/claim", headers=ADMIN, json={
        "holder": ALICE, "resource": GPU, "can_read": True, "can_write": True,
        "can_delegate": True}).status_code == 200
    assert client.post("/delegate", headers=ADMIN, json={
        "holder": BOT, "resource": GPU, "can_read": True}).status_code == 200


def _permitted() -> bool:
    r = client.post("/verify", json={
        "action_id": "read-gpu", "actor": BOT, "resources_read": [GPU]})
    assert r.status_code == 200
    return r.json()["permitted"]


def test_admin_can_revoke_and_it_takes_effect_immediately():
    _grant()
    assert _permitted()
    r = client.post("/revoke", headers=ADMIN, json={"holder_name": "TestBot"})
    assert r.status_code == 200 and r.json()["revoked"] >= 1
    assert not _permitted()


def test_deputy_token_can_revoke():
    _grant()
    r = client.post("/revoke", headers=DEPUTY, json={"holder_name": "TestBot"})
    assert r.status_code == 200
    assert not _permitted()


def test_deputy_token_can_never_grant():
    """The attack: the revoke-only credential is used to mint authority."""
    body_machine = {"machine": BOT, "owner": ALICE}
    assert client.post("/machine", headers=DEPUTY, json=body_machine).status_code == 401
    assert client.post("/claim", headers=DEPUTY, json={
        "holder": ALICE, "resource": GPU, "can_read": True}).status_code == 401
    # deputy token presented in the admin header is just a wrong admin token
    assert client.post("/claim", headers={"X-AuthGate-Admin": DEPUTY_TOKEN}, json={
        "holder": ALICE, "resource": GPU, "can_read": True}).status_code == 401
    assert client.post("/conflict/resolve", headers=DEPUTY, json={}).status_code in (401, 422)


def test_revoke_without_or_with_wrong_token_is_rejected():
    _grant()
    assert client.post("/revoke", json={"holder_name": "TestBot"}).status_code == 401
    assert client.post("/revoke", headers={"X-AuthGate-Revoke": "nope"},
                       json={"holder_name": "TestBot"}).status_code == 401
    assert client.post("/revoke", headers={"X-AuthGate-Revoke": ""},
                       json={"holder_name": "TestBot"}).status_code == 401
    assert _permitted()


def test_admin_token_in_the_revoke_header_does_not_work_and_vice_versa():
    _grant()
    r = client.post("/revoke", headers={"X-AuthGate-Revoke": os.environ["AUTHGATE_ADMIN_TOKEN"]},
                    json={"holder_name": "TestBot"})
    assert r.status_code == 401
    assert _permitted()


def test_equal_admin_and_revoke_tokens_disable_the_deputy_path(monkeypatch):
    """Same value for both would make the 'revoke-only' token an admin token: fail closed."""
    monkeypatch.setenv("AUTHGATE_REVOKE_TOKEN", os.environ["AUTHGATE_ADMIN_TOKEN"])
    _grant()
    r = client.post("/revoke", headers={"X-AuthGate-Revoke": os.environ["AUTHGATE_ADMIN_TOKEN"]},
                    json={"holder_name": "TestBot"})
    assert r.status_code == 401
    assert client.post("/revoke", headers=ADMIN, json={"holder_name": "TestBot"}).status_code == 200


def test_no_revoke_token_configured_means_only_admin_revokes(monkeypatch):
    monkeypatch.delenv("AUTHGATE_REVOKE_TOKEN", raising=False)
    _grant()
    assert client.post("/revoke", headers=DEPUTY, json={"holder_name": "TestBot"}).status_code == 401
    assert client.post("/revoke", headers=ADMIN, json={"holder_name": "TestBot"}).status_code == 200


def test_revoke_on_resource_and_conflicting_options():
    _grant()
    r = client.post("/revoke", headers=DEPUTY,
                    json={"holder_name": "TestBot", "resource_name": "gpu-slot"})
    assert r.status_code == 200 and not _permitted()
    both = client.post("/revoke", headers=DEPUTY, json={
        "holder_name": "TestBot", "resource_name": "gpu-slot", "cascading": True})
    assert both.status_code == 422
    assert client.post("/revoke", headers=DEPUTY, json={"holder_name": ""}).status_code == 422


def test_revoke_cannot_be_undone_by_the_deputy():
    _grant()
    client.post("/revoke", headers=DEPUTY, json={"holder_name": "TestBot"})
    again = client.post("/delegate", headers=DEPUTY, json={"holder": BOT, "resource": GPU, "can_read": True})
    assert again.status_code == 401 and not _permitted()
