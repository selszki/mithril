#!/usr/bin/env python3
"""
ThreatScan Smoke Tests — Layers, Verdict Engine, API
"""
import pytest, os, hashlib, tempfile
from pathlib import Path

from src.models import Verdict, ThreatLevel, LayerResult, Verdict as V, ThreatLevel as T
from src.verdict.engine import (
    compute_score, aggregate_verdict, compute_threat_level,
    decide_block, build_recommendations, assemble_result
)


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def clean_layers():
    return [
        {"layer": "virustotal", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
        {"layer": "clamav", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
        {"layer": "ast", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
        {"layer": "llm", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
        {"layer": "yara", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
    ]

@pytest.fixture
def suspicious_layers():
    return [
        {"layer": "virustotal", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
        {"layer": "clamav", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
        {"layer": "ast", "passed": False, "score": 55, "verdict": "suspicious",
         "details": "3 patterns", "indicators": ["command_injection @ line 2", "exec() call @ line 5"]},
        {"layer": "llm", "passed": False, "score": 40, "verdict": "suspicious",
         "details": "LLM flags", "indicators": ["dynamic code execution"]},
        {"layer": "yara", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
    ]

@pytest.fixture
def dangerous_layers():
    return [
        {"layer": "virustotal", "passed": False, "score": 80, "verdict": "dangerous",
         "details": "7/70 flagged", "indicators": ["Trojan.GenericKD.4"]},
        {"layer": "clamav", "passed": False, "score": 100, "verdict": "dangerous",
         "details": "Heuristics.Protexic.4", "indicators": ["Heuristics.Protexic.4"]},
        {"layer": "ast", "passed": False, "score": 75, "verdict": "dangerous",
         "details": "5 patterns", "indicators": ["command_injection @ line 1", "base64_decode", "child_process.exec"]},
        {"layer": "llm", "passed": False, "score": 85, "verdict": "dangerous",
         "details": "malicious intent confirmed", "indicators": ["obfuscated dropper"]},
        {"layer": "yara", "passed": True, "score": 0, "verdict": "clean",
         "details": "clean", "indicators": []},
    ]


# ── Verdict Engine Tests ────────────────────────────────────────────────────────

class TestVerdictEngine:
    def test_clean_file_all_pass(self, clean_layers):
        score, indicators = compute_score([LayerResult(**l) for l in clean_layers])
        verdict = aggregate_verdict([LayerResult(**l) for l in clean_layers])
        assert verdict == Verdict.CLEAN
        assert score < 10
        assert len(indicators) == 0

    def test_suspicious_aggregation(self, suspicious_layers):
        results = [LayerResult(**l) for l in suspicious_layers]
        verdict = aggregate_verdict(results)
        assert verdict == Verdict.SUSPICIOUS

    def test_dangerous_aggregation(self, dangerous_layers):
        results = [LayerResult(**l) for l in dangerous_layers]
        verdict = aggregate_verdict(results)
        assert verdict == Verdict.DANGEROUS

    def test_score_weighted(self, dangerous_layers):
        score, _ = compute_score([LayerResult(**l) for l in dangerous_layers])
        assert score >= 50

    def test_block_decision_dangerous(self):
        assert decide_block(80, Verdict.DANGEROUS, ThreatLevel.CRITICAL) is True

    def test_block_decision_clean(self):
        assert decide_block(5, Verdict.CLEAN, ThreatLevel.NONE) is False

    def test_block_decision_high_score(self):
        assert decide_block(70, Verdict.SUSPICIOUS, ThreatLevel.HIGH) is True

    def test_recommendations_dangerous(self):
        recs = build_recommendations(Verdict.DANGEROUS, ["command_injection", "obfuscated"])
        assert any("NOT execute" in r for r in recs)

    def test_recommendations_suspicious(self):
        recs = build_recommendations(Verdict.SUSPICIOUS, [])
        assert any("review" in r.lower() for r in recs)

    def test_assemble_result(self, clean_layers):
        result = assemble_result("test-req-123", "deadbeef", clean_layers, 500)
        assert result["verdict"] == "clean"
        assert result["blocked"] is False
        assert result["overall_score"] < 10
        assert "layers" in result
        assert len(result["layers"]) == 5

    def test_assemble_result_dangerous(self, dangerous_layers):
        result = assemble_result("test-req-456", "badf00d", dangerous_layers, 1500)
        assert result["verdict"] == "dangerous"
        assert result["blocked"] is True
        assert result["overall_score"] >= 50
        assert result["quarantined"] is True


# ── Layer Scanner Tests ────────────────────────────────────────────────────────

class TestLayers:
    def test_virustotal_missing_key(self):
        from scanners.virustotal import check_hash
        os.environ.pop("VT_API_KEY", None)
        r = check_hash("deadbeef1234567890deadbeef1234567890deadbeef1234567890deadbeef")
        assert r["passed"] is True
        assert r["layer"] == "virustotal"

    def test_virustotal_hash_computation(self):
        # SHA-256 of "test" = 9f86d081... in hex
        h = hashlib.sha256(b"test").hexdigest()
        assert len(h) == 64

    def test_clamav_no_file(self):
        from scanners.clamav import scan_file
        r = scan_file("/nonexistent/file/path/xyz123")
        assert r["passed"] is False
        assert r["layer"] == "clamav"

    def test_clamav_real_file(self):
        from scanners.clamav import scan_file
        r = scan_file("/bin/ls")
        assert r["layer"] == "clamav"
        assert "passed" in r

    def test_ast_detect_language(self):
        from scanners.ast_scanner import detect_language
        assert detect_language("test.py") == "python"
        assert detect_language("test.js") == "javascript"
        assert detect_language("test.ts") == "typescript"
        assert detect_language("test.sh") == "bash"
        assert detect_language("test.go") == "go"
        # Arbitrary path should not throw
        lang = detect_language("/some/path/file.PHP")
        assert lang in ("php", "generic")

    def test_ast_scan_self(self):
        from scanners.ast_scanner import scan_file
        # Scanning this test file — AST may flag it since it contains "assert", "eval" in test code
        r = scan_file(__file__)
        assert r["layer"] == "ast"
        assert "language" in r
        # Pass/fail depends on content — just verify it ran
        assert "verdict" in r

    def test_ast_scan_nonexistent(self):
        from scanners.ast_scanner import scan_file
        r = scan_file("/nonexistent")
        assert r["passed"] is False

    def test_llm_screen_nonexistent(self):
        from scanners.llm_screen import screen_file_sync
        r = screen_file_sync("/nonexistent/file.py")
        # Should gracefully handle missing file
        assert "layer" in r


# ── API Tests ──────────────────────────────────────────────────────────────────

class TestAPI:
    def test_health(self):
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app)
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
        assert "layers" in resp.json()
        assert len(resp.json()["layers"]) == 5

    def test_scan_by_hash_not_found(self):
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app)
        h = "a" * 64  # valid SHA-256 format but not in VT
        resp = client.get(f"/scan/hash/{h}")
        assert resp.status_code == 200
        result = resp.json()
        # When VT_API_KEY is not set, check_hash returns passed=True with error message
        assert result["passed"] is True
        assert result["layer"] == "virustotal"

    def test_batch_scan(self):
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app)
        hashes = ["a" * 64, "b" * 64, "deadbeef1234567890deadbeef1234567890deadbeef1234567890deadbeef"]
        resp = client.post("/scan/batch", json=hashes)
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 3
        assert all("verdict" in r for r in data["results"])


if __name__ == "__main__":
    pytest.main([__file__, "-v"])