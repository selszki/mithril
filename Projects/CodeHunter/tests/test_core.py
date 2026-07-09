#!/usr/bin/env python3
"""
CodeHunter Smoke Tests — Scanner Core, CVSS, Canonical Models, Scope
"""
import pytest, sys, os, json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanners.cvss_calc import calculate_cvss
from scanners.canonical import Finding, SEVERITY_CVSS
from scanners.scope import parse_scope, ScopeConfig


class TestCVSS:
    """CVSS 3.1 score calculation."""

    def test_cvss_critical(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        score, severity, _ = calculate_cvss(vector)
        assert severity == "CRITICAL"
        assert score >= 9.0  # 9.8 actual

    def test_cvss_high_severity(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        score, severity, _ = calculate_cvss(vector)
        assert severity == "HIGH"
        assert score >= 7.0  # 7.5 actual

    def test_cvss_returns_tuple(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        result = calculate_cvss(vector)
        assert len(result) == 3
        score, severity, vector_out = result
        assert isinstance(score, float)
        assert isinstance(severity, str)
        assert isinstance(vector_out, str)

    def test_cvss_severity_mapping(self):
        """SEVERITY_CVSS maps severity names to minimum CVSS scores."""
        assert SEVERITY_CVSS["CRITICAL"] == 9.0
        assert SEVERITY_CVSS["HIGH"] == 7.0
        assert SEVERITY_CVSS["MEDIUM"] == 5.0
        assert SEVERITY_CVSS["LOW"] == 2.5
        assert SEVERITY_CVSS["INFO"] == 0.0


class TestCanonical:
    """Canonical Finding model."""

    def test_finding_minimal(self):
        f = Finding(title="test", severity="HIGH", scanner_source="semgrep")
        assert f.title == "test"
        assert f.severity == "HIGH"
        assert f.scanner_source == "semgrep"

    def test_finding_with_cvss(self):
        f = Finding(
            title="XSS in /admin endpoint",
            severity="HIGH",
            scanner_source="semgrep",
            cwe_id="CWE-79",
            cvss_score=8.1,
        )
        assert f.severity == "HIGH"
        assert f.cwe_id == "CWE-79"
        assert f.cvss_score == 8.1

    def test_finding_to_dict(self):
        f = Finding(title="SQL Injection", severity="CRITICAL", scanner_source="semgrep")
        d = f.to_dict()
        assert d["title"] == "SQL Injection"
        assert d["severity"] == "CRITICAL"


class TestScope:
    """Scope parsing and enforcement."""

    def test_scope_exact_match(self):
        """parse_scope returns ScopeConfig with regex patterns for in/out scope."""
        result = parse_scope("in_scope: target\\.com\nout_scope: dev\\.target\\.com")
        # parse_scope stores patterns with in_scope:/out_scope: prefix stripped and escaped
        assert any("target" in p for p in result.in_scope)
        assert len(result.in_scope) >= 1

    def test_scope_parse_format(self):
        text = "in_scope: target.com\nin_scope: api.target.com"
        result = parse_scope(text)
        assert len(result.in_scope) == 2

    def test_scope_empty(self):
        result = parse_scope("")
        assert result.in_scope == []
        assert result.out_scope == []


class TestModels:
    """API request/response models."""

    def test_analyze_request(self):
        from backend.models import AnalyzeRequest
        r = AnalyzeRequest(code="SELECT * FROM users", language="python")
        assert r.language == "python"
        assert "users" in r.code

    def test_health_response(self):
        from backend.models import HealthResponse, ServiceHealth
        services = ServiceHealth(mysql="ok", redis="ok", qdrant="ok")
        h = HealthResponse(status="ok", version="0.1.0", services=services)
        assert h.status == "ok"
        assert h.services.mysql == "ok"
        assert h.services.redis == "ok"
        assert h.services.qdrant == "ok"

    def test_code_match(self):
        from backend.models import CodeMatch
        m = CodeMatch(
            cve_id="CVE-2024-1234",
            title="SQL Injection in login",
            severity="HIGH",
            source="nvd",
            matched_code="SELECT * FROM users",
            similarity_score=0.92,
        )
        assert m.cve_id == "CVE-2024-1234"
        assert m.similarity_score == 0.92
