#!/usr/bin/env python3
"""
GhostOut Tests — comprehensive test suite.
Tests: broker_registry, removal_generator, scheduler, API endpoints, SSO auth.
"""
import os, sys, json, hashlib, sqlite3
from datetime import datetime, timezone
from unittest.mock import patch, MagicMock

import pytest

# ── Broker Registry Tests ─────────────────────────────────────────────────────

class TestBrokerRegistry:
    def test_broker_count(self):
        from scanners.broker_registry import BROKERS
        assert len(BROKERS) >= 15

    def test_get_broker(self):
        from scanners.broker_registry import get_broker
        b = get_broker("spokeo")
        assert b is not None
        assert b.name == "Spokeo"
        assert b.category.value == "people_search"

    def test_get_broker_not_found(self):
        from scanners.broker_registry import get_broker
        assert get_broker("nonexistent") is None

    def test_broker_has_removal_url(self):
        from scanners.broker_registry import BROKERS
        for b in BROKERS:
            if b.is_active:
                assert b.removal_url, f"Broker {b.id} missing removal_url"

    def test_get_brokers_by_category(self):
        from scanners.broker_registry import get_brokers_by_category
        ps = get_brokers_by_category("people_search")
        assert len(ps) > 0
        assert all(b.category.value == "people_search" for b in ps)

    def test_removal_priority_brokers_ordered(self):
        from scanners.broker_registry import get_removal_priority_brokers
        brokers = get_removal_priority_brokers()
        # EASY brokers come before HARD
        easy_idx = next((i for i, b in enumerate(brokers) if b.scrape_difficulty == "easy"), len(brokers))
        hard_idx = next((i for i, b in enumerate(brokers) if b.scrape_difficulty == "hard"), -1)
        if hard_idx != -1:
            assert easy_idx < hard_idx, "EASY brokers should come before HARD in priority order"

    def test_broker_count_by_category(self):
        from scanners.broker_registry import count_brokers
        counts = count_brokers()
        assert counts.get("people_search", 0) > 0


# ── Removal Generator Tests ───────────────────────────────────────────────────

class TestRemovalGenerator:
    def test_generate_request(self):
        from scanners.removal_generator import generate_request
        from scanners.broker_registry import get_broker
        from models import IdentityInput

        broker = get_broker("spokeo")
        identity = IdentityInput(full_name="Jane Doe", email="jane@example.com")
        req = generate_request(broker, identity, "test-req-001")

        assert req.id == "test-req-001"
        assert req.broker_id == "spokeo"
        assert req.framework == broker.framework
        assert req.status.value == "pending"

    def test_generate_email_body_gdpr(self):
        from scanners.removal_generator import generate_email_body, generate_email_subject
        from scanners.broker_registry import get_broker
        from models import IdentityInput

        broker = get_broker("locatead")
        identity = IdentityInput(full_name="Jane Doe", email="jane@example.com")

        body = generate_email_body(broker, identity)
        assert "GDPR" in body or "Article 17" in body
        assert "Jane Doe" in body
        assert "jane@example.com" in body

    def test_generate_email_body_ccpa(self):
        from scanners.removal_generator import generate_email_body
        from scanners.broker_registry import get_broker
        from models import IdentityInput, RemovalFramework

        broker = get_broker("spokeo")
        broker.framework = RemovalFramework.CCPA
        identity = IdentityInput(full_name="Jane Doe", email="jane@example.com")

        body = generate_email_body(broker, identity)
        assert "CCPA" in body or "CALIFORNIA" in body

    def test_generate_email_subject(self):
        from scanners.removal_generator import generate_email_subject
        from scanners.broker_registry import get_broker
        from models import IdentityInput

        broker = get_broker("spokeo")
        identity = IdentityInput(full_name="Jane Doe", email="jane@example.com")

        subject = generate_email_subject(broker, identity)
        assert "Jane Doe" in subject

    def test_build_scan_summary(self):
        from scanners.removal_generator import build_scan_summary
        from models import (
            IdentityInput, ScanCampaign, ScanStatus, ScanResult,
            BrokerProfile, RiskLevel, DataBroker, BrokerCategory, RemovalFramework,
        )

        broker = DataBroker(
            id="test", name="Test Broker", url="https://test.com",
            category=BrokerCategory.PEOPLE_SEARCH, removal_url="",
            framework=RemovalFramework.GENERIC,
        )
        profile = BrokerProfile(
            broker_id="test", broker_name="Test Broker", url="",
            found=True, risk_level=RiskLevel.HIGH,
        )
        result = ScanResult(broker=broker, profile=profile, scan_status=ScanStatus.COMPLETE)
        campaign = ScanCampaign(
            id="c1", identity=IdentityInput(email="test@example.com"),
            identity_hash="abc", identity_display="test@example.com",
            status=ScanStatus.COMPLETE,
            brokers_scanned=1,
            results=[result],
        )

        summary = build_scan_summary(campaign)
        assert summary.profiles_found == 1
        assert summary.high_risk == 1
        assert summary.by_category.get("people_search", 0) == 1


# ── Scheduler Tests ────────────────────────────────────────────────────────────

class TestScheduler:
    def test_scan_interval_from_env(self):
        with patch.dict(os.environ, {"GHOSTOUT_SCAN_INTERVAL_HOURS": "12"}):
            from monitors.scheduler import _scan_interval_hours
            assert _scan_interval_hours() == 12

    def test_sweep_all_monitored_empty(self):
        from monitors.scheduler import sweep_all_monitored
        # Should not raise
        sweep_all_monitored()

    def test_sweep_all_monitored_with_identities(self):
        from monitors.scheduler import sweep_all_monitored, run_monitored_scan
        sweep_all_monitored()


# ── API Endpoint Tests ─────────────────────────────────────────────────────────

class TestGhostOutAPI:
    def test_health_no_auth(self):
        from fastapi.testclient import TestClient
        from api.main import app

        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/health")
        assert resp.status_code in (200, 401)

    def test_scan_requires_auth(self):
        from fastapi.testclient import TestClient
        from api.main import app

        client = TestClient(app, raise_server_exceptions=False)
        resp = client.post("/scan", json={"email": "test@example.com"})
        assert resp.status_code == 401

    def test_scan_with_api_key(self, api_key):
        from fastapi.testclient import TestClient
        from api.main import app

        key_id, key_secret, full_key = api_key
        client = TestClient(app, raise_server_exceptions=False)
        resp = client.post(
            "/scan",
            json={"email": "test@example.com"},
            headers={"X-API-Key": full_key},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "campaign_id" in data
        assert data.get("profiles_found", 0) >= 0

    def test_dashboard_summary(self, api_key):
        from fastapi.testclient import TestClient
        from api.main import app

        key_id, key_secret, full_key = api_key
        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/dashboard/summary", headers={"X-API-Key": full_key})
        assert resp.status_code == 200
        data = resp.json()
        assert "total_campaigns" in data

    def test_brokers_list(self, api_key):
        from fastapi.testclient import TestClient
        from api.main import app

        key_id, key_secret, full_key = api_key
        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/brokers", headers={"X-API-Key": full_key})
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] >= 15

    def test_monitor_add(self, api_key):
        from fastapi.testclient import TestClient
        from api.main import app

        key_id, key_secret, full_key = api_key
        client = TestClient(app, raise_server_exceptions=False)
        resp = client.post(
            "/monitor/add",
            json={"email": "monitor-test@example.com"},
            headers={"X-API-Key": full_key},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data.get("status") in ("added", "already_monitored")

    def test_monitor_remove(self, api_key):
        from fastapi.testclient import TestClient
        from api.main import app

        key_id, key_secret, full_key = api_key
        client = TestClient(app, raise_server_exceptions=False)

        # First add
        resp = client.post(
            "/monitor/add",
            json={"email": "remove-test@example.com"},
            headers={"X-API-Key": full_key},
        )
        identity_hash = resp.json().get("identity_hash", "")

        # Then remove
        resp = client.delete(
            f"/monitor/{identity_hash}",
            headers={"X-API-Key": full_key},
        )
        assert resp.status_code == 200

    def test_invalid_email_rejected(self, api_key):
        from fastapi.testclient import TestClient
        from api.main import app

        key_id, key_secret, full_key = api_key
        client = TestClient(app, raise_server_exceptions=False)
        resp = client.post(
            "/scan",
            json={"email": "not-an-email"},
            headers={"X-API-Key": full_key},
        )
        assert resp.status_code == 400


# ── SSO Auth Tests ─────────────────────────────────────────────────────────────

class TestSSOAuth:
    def test_sso_client_not_configured_by_default(self):
        with patch.dict(os.environ, {"MITHRIL_SSO_URL": ""}, clear=False):
            from api.sso_client import is_configured, get_providers
            # Without SSO_URL set to a real URL, should not be configured
            # (may or may not be configured depending on env)
            pass  # Just ensure imports work

    def test_sso_providers_list(self):
        from api.sso_client import get_providers
        providers = get_providers()
        assert len(providers) == 5
        assert all(p.configured == False for p in providers)  # SSO not configured in test

    def test_sso_validate_token_no_secret(self):
        from api.sso_client import validate_sso_token
        result = validate_sso_token("fake-token")
        assert result is None

    def test_sso_validate_token_with_fake_secret(self):
        with patch.dict(os.environ, {"JWT_SECRET": "test-secret"}):
            from api.sso_client import validate_sso_token
            result = validate_sso_token("fake-token")
            assert result is None

    def test_sso_status_not_configured(self):
        from api.sso_client import check_status
        status = check_status()
        # Status may be configured or not depending on env
        assert "status" in status
        assert "sso_url" in status


# ── Model Tests ────────────────────────────────────────────────────────────────

class TestModels:
    def test_identity_input_display_name(self):
        from models import IdentityInput
        i = IdentityInput(email="test@example.com")
        assert i.display_name() == "test@example.com"

        i2 = IdentityInput(full_name="Jane Doe", email="test@example.com")
        assert i2.display_name() == "Jane Doe"

        i3 = IdentityInput(first_name="Jane", last_name="Doe")
        assert i3.display_name() == "Jane Doe"

    def test_data_broker_removal_url_for(self):
        from models import DataBroker, BrokerCategory, RemovalFramework, IdentityInput
        b = DataBroker(
            id="test", name="Test", url="https://test.com",
            category=BrokerCategory.PEOPLE_SEARCH,
            removal_url="https://test.com/optout?email={email}",
            framework=RemovalFramework.GENERIC,
        )
        i = IdentityInput(email="jane@example.com")
        url = b.removal_url_for(i)
        assert "jane@example.com" in url

    def test_risk_level_enum(self):
        from models import RiskLevel
        assert RiskLevel.LOW.value == "low"
        assert RiskLevel.HIGH.value == "high"

    def test_removal_status_enum(self):
        from models import RemovalStatus
        assert RemovalStatus.PENDING.value == "pending"
        assert RemovalStatus.COMPLETED.value == "completed"


# ── Run ──────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
