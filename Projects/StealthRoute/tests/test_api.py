"""Tests for StealthRoute API endpoints — all require X-Mesh-Secret."""

import os, pytest
from fastapi.testclient import TestClient

os.environ["STEALTH_MESH_SECRET"] = "test-secret-!@#$%^&*()"

from src.api.main import app


@pytest.fixture
def client():
    """Pre-authenticated test client using the test mesh secret."""
    return TestClient(app, headers={"x-mesh-secret": "test-secret-!@#$%^&*()"})


def test_health():
    resp = TestClient(app).get("/health")
    assert resp.status_code == 200
    assert resp.json()["product"] == "StealthRoute"


def test_start_node(client):
    resp = client.post("/start", params={
        "relay_enabled": True,
        "exit_enabled": False,
        "listen_port": 8472,
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["relay_enabled"] is True
    assert data["exit_enabled"] is False


def test_identity_requires_start(client):
    resp = client.get("/identity")
    assert resp.status_code in (200, 503)


def test_identity_after_start(client):
    client.post("/start")
    resp = client.get("/identity")
    assert resp.status_code == 200
    data = resp.json()
    assert "node_id" in data
    assert "public_key" in data


def test_status_after_start(client):
    client.post("/start")
    resp = client.get("/status")
    assert resp.status_code == 200
    assert "node_id" in resp.json()


def test_bootstrap(client):
    client.post("/start")
    seeds = [
        {"node_id": "a" * 64, "ip": "1.2.3.4", "port": 8472},
        {"node_id": "b" * 64, "ip": "5.6.7.8", "port": 8472},
    ]
    resp = client.post("/bootstrap", json=seeds)
    assert resp.status_code == 200
    assert "reachable_seeds" in resp.json()


def test_peers_empty(client):
    client.post("/start")
    resp = client.get("/peers")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_circuit_creation(client):
    client.post("/start")
    path = ["n1", "n2", "n3"]
    resp = client.post("/circuits", params={"path": path})
    assert resp.status_code == 200
    assert "circuit_id" in resp.json()


def test_list_circuits(client):
    client.post("/start")
    client.post("/circuits", params={"path": ["a", "b"]})
    resp = client.get("/circuits")
    assert resp.status_code == 200
    assert len(resp.json()) >= 1


def test_credit_get_no_user(client):
    resp = client.get("/credits/alice_test")
    assert resp.status_code == 200
    data = resp.json()
    assert data["user_id"] == "alice_test"
    assert data["balance"] == 0


def test_credit_grant(client):
    resp = client.post("/credits/bob_test/grant", params={"amount": 100})
    assert resp.status_code == 200
    assert resp.json()["new_balance"] == 100


def test_credit_spend(client):
    client.post("/credits/charlie_test/grant", params={"amount": 100})
    resp = client.post("/credits/charlie_test/spend", params={"amount": 30})
    assert resp.status_code == 200
    assert resp.json()["new_balance"] == 70


def test_credit_spend_insufficient(client):
    client.post("/credits/dave_test/grant", params={"amount": 50})
    resp = client.post("/credits/dave_test/spend", params={"amount": 100})
    assert resp.status_code == 422


def test_credit_audit(client):
    client.post("/credits/eve_test/grant", params={"amount": 100})
    resp = client.get("/credits/audit")
    assert resp.status_code == 200
    data = resp.json()
    assert "total_users" in data
    assert "total_balance" in data


def test_unauthenticated_request_rejected():
    """Without X-Mesh-Secret, requests must be rejected."""
    bare = TestClient(app)
    resp = bare.post("/start")
    assert resp.status_code == 422  # missing required header
    resp = bare.get("/credits/alice_test")
    assert resp.status_code == 422
