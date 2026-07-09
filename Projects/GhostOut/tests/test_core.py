#!/usr/bin/env python3
"""
GhostOut Smoke Tests — Models, Broker Registry, Removal Generator, API
All API tests use dependency override to bypass auth.
"""
import pytest, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from fastapi.testclient import TestClient

from models import (
    IdentityInput, DataBroker, BrokerProfile, ScanCampaign, ScanResult,
    RemovalRequest, RemovalFramework, RemovalStatus, BrokerCategory,
    ScanStatus, RiskLevel, ScanRequest, ScanResponse, DashboardSummary,
)
from scanners.broker_registry import get_all_brokers, get_broker, get_brokers_by_category
from scanners.removal_generator import (
    generate_request, generate_email_body, generate_email_subject,
    build_scan_summary, TEMPLATES, _identity_hash,
)


# ── Auth bypass fixture ──────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def bypass_auth():
    """Apply auth override to all API tests — runs automatically."""
    from api.main import app, get_auth_user
    app.dependency_overrides[get_auth_user] = lambda: "test-user-001"
    yield
    app.dependency_overrides.clear()


@pytest.fixture
def client():
    from api.main import app as _app, get_auth_user
    _app.dependency_overrides[get_auth_user] = lambda: "test-user-001"
    with TestClient(_app) as c:
        yield c
    _app.dependency_overrides.clear()


# ── Identity Tests ────────────────────────────────────────────────────────────

class TestIdentity:
    def test_display_name_full(self):
        i = IdentityInput(full_name="Jane Doe", email="jane@example.com")
        assert i.display_name() == "Jane Doe"

    def test_display_name_partial(self):
        i = IdentityInput(first_name="Jane", last_name="Doe", email="jane@example.com")
        assert i.display_name() == "Jane Doe"

    def test_display_name_email_fallback(self):
        i = IdentityInput(email="jane@example.com")
        assert i.display_name() == "jane@example.com"

    def test_identity_hash_stable(self):
        i = IdentityInput(email="test@example.com")
        assert _identity_hash(i) == _identity_hash(i)

    def test_different_email_different_hash(self):
        i1 = IdentityInput(email="a@example.com")
        i2 = IdentityInput(email="b@example.com")
        assert _identity_hash(i1) != _identity_hash(i2)


# ── Broker Registry Tests ─────────────────────────────────────────────────────

class TestBrokerRegistry:
    def test_broker_count(self):
        brokers = get_all_brokers()
        assert len(brokers) > 10

    def test_get_broker(self):
        broker = get_broker("spokeo")
        assert broker is not None
        assert broker.name == "Spokeo"
        assert broker.category == BrokerCategory.PEOPLE_SEARCH

    def test_get_broker_not_found(self):
        assert get_broker("nonexistent") is None

    def test_get_by_category(self):
        people = get_brokers_by_category("people_search")
        assert len(people) > 0
        assert all(b.category == BrokerCategory.PEOPLE_SEARCH for b in people)

    def test_broker_removal_url_substitution(self):
        broker = get_broker("spokeo")
        i = IdentityInput(full_name="Jane Doe", email="jane@example.com")
        url = broker.removal_url_for(i)
        assert url is not None


# ── Removal Generator Tests ───────────────────────────────────────────────────

class TestRemovalGenerator:
    def test_gdpr_template_exists(self):
        assert RemovalFramework.GDPR in TEMPLATES
        assert len(TEMPLATES[RemovalFramework.GDPR]) > 100

    def test_ccpa_template_exists(self):
        assert RemovalFramework.CCPA in TEMPLATES
        assert len(TEMPLATES[RemovalFramework.CCPA]) > 50

    def test_generate_request(self):
        broker = get_broker("spokeo")
        identity = IdentityInput(full_name="Jane Doe", email="jane@example.com")
        req = generate_request(broker, identity, "req-001")
        assert req.id == "req-001"
        assert req.broker_id == "spokeo"
        assert req.status == RemovalStatus.PENDING
        assert req.framework == broker.framework

    def test_generate_email_body(self):
        broker = get_broker("spokeo")
        identity = IdentityInput(full_name="Jane Doe", email="jane@example.com")
        body = generate_email_body(broker, identity)
        assert len(body) > 50

    def test_generate_email_subject(self):
        broker = get_broker("spokeo")
        identity = IdentityInput(full_name="Jane Doe")
        subject = generate_email_subject(broker, identity)
        assert "Jane" in subject or "Doe" in subject
        assert len(subject) < 100


# ── Scan Summary Tests ────────────────────────────────────────────────────────

class TestScanSummary:
    def test_build_summary_empty(self):
        identity = IdentityInput(email="test@example.com")
        campaign = ScanCampaign(
            id="c1", identity=identity,
            identity_hash="abc", identity_display="Test User",
        )
        summary = build_scan_summary(campaign)
        assert summary.total_brokers_scanned == 0
        assert summary.profiles_found == 0

    def test_build_summary_with_results(self):
        identity = IdentityInput(email="test@example.com")
        campaign = ScanCampaign(
            id="c1", identity=identity,
            identity_hash="abc", identity_display="Test User",
            results=[
                ScanResult(
                    broker=get_all_brokers()[0],
                    profile=BrokerProfile(
                        broker_id="test", broker_name="Test",
                        url="https://test.com", found=True,
                        risk_level=RiskLevel.HIGH,
                        data_types=["email", "phone"],
                    ),
                    scan_status=ScanStatus.COMPLETE,
                )
            ],
        )
        campaign.brokers_scanned = 1
        campaign.profiles_found = 1
        summary = build_scan_summary(campaign)
        assert summary.profiles_found == 1
        assert summary.high_risk == 1


# ── API Tests ─────────────────────────────────────────────────────────────────

class TestAPI:
    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_list_brokers(self, client):
        resp = client.get("/brokers")
        assert resp.status_code == 200
        data = resp.json()
        assert "brokers" in data
        assert data["count"] > 10

    def test_get_broker(self, client):
        resp = client.get("/brokers/spokeo")
        assert resp.status_code == 200
        assert resp.json()["id"] == "spokeo"

    def test_get_broker_not_found(self, client):
        resp = client.get("/brokers/nonexistent")
        assert resp.status_code == 404

    def test_start_scan(self, client):
        resp = client.post("/scan", json={"email": "test@example.com", "full_name": "Jane Doe"})
        assert resp.status_code == 200
        data = resp.json()
        assert "campaign_id" in data

    def test_start_scan_requires_identity(self, client):
        resp = client.post("/scan", json={})
        assert resp.status_code == 400

    def test_dashboard_summary(self, client):
        resp = client.get("/dashboard/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_campaigns" in data

    def test_monitor_add(self, client):
        resp = client.post("/monitor/add", json={"email": "monitor-test@example.com"})
        assert resp.status_code == 200
        data = resp.json()
        assert "identity_hash" in data

    def test_brokers_categories(self, client):
        resp = client.get("/brokers/categories")
        assert resp.status_code == 200
        data = resp.json()
        assert "categories" in data
        assert len(data["categories"]) > 0

    def test_metrics_endpoint(self, client):
        resp = client.get("/metrics")
        assert resp.status_code == 200
        assert "ghostout_campaigns_total" in resp.text

    def test_scan_requires_identity_not_email_only(self, client):
        resp = client.post("/scan", json={"full_name": "No Contact"})
        assert resp.status_code == 400

    def test_alerts_create(self, client):
        resp = client.post("/alerts", params={
            "campaign_id": "test-campaign",
            "alert_type": "profile_found",
            "severity": "high",
            "message": "Profile found on broker",
        })
        assert resp.status_code == 200

    def test_alerts_list(self, client):
        resp = client.get("/alerts")
        assert resp.status_code == 200
        assert "alerts" in resp.json()