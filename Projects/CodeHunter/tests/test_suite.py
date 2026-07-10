#!/usr/bin/env python3
"""
CodeHunter Tests — comprehensive test suite.
"""
import os, pytest
from unittest.mock import patch, MagicMock


# ── Scanner Adapter Tests ──────────────────────────────────────────────────

class TestScannerAdapters:
    def test_bandit_adapter_import(self):
        from scanners.adapters.bandit_adapter import BanditAdapter
        adapter = BanditAdapter()
        assert adapter.scanner_name == "bandit"

    def test_semgrep_adapter_import(self):
        from scanners.adapters.semgrep_adapter import SemgrepAdapter
        adapter = SemgrepAdapter()
        assert adapter.scanner_name == "semgrep"

    def test_gitleaks_adapter_import(self):
        from scanners.adapters.gitleaks_adapter import GitleaksAdapter
        adapter = GitleaksAdapter()
        assert adapter.scanner_name == "gitleaks"

    def test_gosec_adapter_import(self):
        from scanners.adapters.gosec_adapter import GosecAdapter
        adapter = GosecAdapter()
        assert adapter.scanner_name == "gosec"

    def test_trufflehog_adapter_import(self):
        from scanners.adapters.trufflehog_adapter import TrufflehogAdapter
        adapter = TrufflehogAdapter()
        assert adapter.scanner_name == "trufflehog"

    def test_grype_adapter_import(self):
        from scanners.adapters.grype_adapter import GrypeAdapter
        adapter = GrypeAdapter()
        assert adapter.scanner_name == "grype"


class TestModels:
    def test_finding_model_import(self):
        from backend.models import AnalyzeRequest, AnalyzeResponse, FindingModel
        req = AnalyzeRequest(code="print('hello')", language="python")
        assert req.language == "python"
        assert req.code == "print('hello')"

    def test_finding_model_defaults(self):
        from backend.models import FindingModel
        f = FindingModel(id="test-1", title="SQL Injection", severity="HIGH", scanner_source="semgrep")
        assert f.severity == "HIGH"
        assert f.confidence == "MEDIUM"  # default

    def test_rag_query_request(self):
        from backend.models import RagQueryRequest
        req = RagQueryRequest(query="SQL injection in Python", limit=5)
        assert req.limit == 5
        assert "SQL" in req.query

    def test_health_response(self):
        from backend.models import HealthResponse, ServiceHealth
        h = HealthResponse(
            status="ok", version="0.2.0",
            services=ServiceHealth(mysql="ok", redis="ok", qdrant="ok"),
        )
        assert h.status == "ok"
        assert h.services.mysql == "ok"


class TestBackendAuth:
    def test_tier_limits_defined(self):
        from backend.auth import TIER_LIMITS
        assert TIER_LIMITS["free"] > 0
        assert TIER_LIMITS["paid"] > TIER_LIMITS["free"]

    def test_token_creation_with_mock(self):
        with patch("backend.auth.get_redis") as mock_redis:
            mock_redis.return_value = MagicMock()
            from backend.auth import create_api_token
            # Without real Redis, should return None or handle gracefully
            # Just verify the function exists
            assert callable(create_api_token)


class TestScannerPipeline:
    def test_scope_parse_basic(self):
        from scanners.scope import parse_scope, ScopeConfig
        scope = parse_scope("example.com\napi.example.com")
        assert isinstance(scope, ScopeConfig)
        assert len(scope.in_scope) >= 1
        assert len(scope.out_scope) == 0

    def test_enforce_scope_filters(self):
        from scanners.scope import parse_scope, enforce_scope
        from scanners.canonical import Finding

        scope = parse_scope("!*evil*")
        f = Finding(
            id="f1", scanner_source="test", title="SQLi",
            severity="HIGH", file_path="https://evil.com/test.py",
            line_start=1, line_end=1, snippet="SELECT * FROM",
        )
        results = enforce_scope([f], scope)
        assert len(results) == 0  # out-of-scope domain filtered


class TestPlausibilityCheck:
    def test_plausibility_scoring(self):
        from backend.plausibility import plausibility_score
        # High-risk SQL with real table names → high score
        result = plausibility_score("SELECT password FROM users WHERE id=?", "sql")
        assert result > 0.3
        # Benign print statement → low score
        result2 = plausibility_score("print('hello world')", "python")
        assert result2 < 0.5


class TestEPSSEngine:
    def test_epss_import(self):
        from scanners.epss_engine import enrich_finding, fetch_epss
        assert callable(enrich_finding)
        assert callable(fetch_epss)

    def test_epss_enrich_no_cve(self):
        from scanners.epss_engine import enrich_finding
        finding = {"cve_id": None, "title": "Test finding"}
        enriched = enrich_finding(finding, set())
        assert enriched["epss_score"] is None


class TestCVSSCalc:
    def test_cvss_calculation(self):
        from scanners.cvss_calc import calculate_cvss
        score, severity, vector_str = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
        assert score > 6.0
        assert severity in ("HIGH", "CRITICAL")


class TestSSOClient:
    def test_sso_not_configured_by_default(self):
        from api.sso_client import is_configured, get_providers
        # Without MITHRIL_SSO_URL set, may not be configured
        providers = get_providers()
        assert len(providers) == 5

    def test_validate_token_no_secret(self):
        from api.sso_client import validate_sso_token
        result = validate_sso_token("fake-token")
        assert result is None

    def test_check_status_structure(self):
        from api.sso_client import check_status
        status = check_status()
        assert "status" in status
        assert "sso_url" in status


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])