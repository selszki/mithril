#!/usr/bin/env python3
"""
RedFlag Code Review Engine Tests — Analyzer, Comparator, AST, ReviewEngine.
"""
import pytest, sys, os, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from codereview.analyzer import CodeAnalyzer, AnalysisConfig
from codereview.comparator import CodeComparator
from codereview.ast_analyzer import ASTAnalyzer, analyze_code_ast
from models import CodeIssue, IssueSeverity, IssueType


class TestCodeAnalyzer:
    """Tests for the CodeAnalyzer — security + anti-pattern + architecture checks."""

    def test_sql_injection_detected(self):
        analyzer = CodeAnalyzer()
        code = """
def get_user(username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
"""
        result = analyzer.analyze(code, "python", "auth.py")
        # SQL injection is detected (critical issue found)
        assert result.critical_count >= 1
        assert any(i.cwe_id == "CWE-89" for i in result.issues)

    def test_command_injection_os_system(self):
        analyzer = CodeAnalyzer()
        code = 'os.system("ls " + user_input)'
        result = analyzer.analyze(code, "python", "shell.py")
        assert result.critical_count >= 1
        assert any(i.type == IssueType.SECURITY_VULNERABILITY for i in result.issues)

    def test_hardcoded_password_detected(self):
        analyzer = CodeAnalyzer()
        code = 'password = "hunter2!"'
        result = analyzer.analyze(code, "python", "config.py")
        # 9 chars >= 8 threshold
        assert result.high_count >= 1
        assert any("password" in i.description.lower() for i in result.issues)

    def test_hardcoded_api_key_detected(self):
        analyzer = CodeAnalyzer()
        code = 'api_key = "sk_live_abcdefghijk123456"'
        result = analyzer.analyze(code, "python", "client.py")
        assert result.high_count >= 1

    def test_eval_detected(self):
        analyzer = CodeAnalyzer()
        code = 'eval(user_input)'
        result = analyzer.analyze(code, "python", "dyn.py")
        assert result.critical_count >= 1

    def test_no_issues_clean_code(self):
        analyzer = CodeAnalyzer()
        code = """
def hash_password(password: str) -> str:
    import hashlib, secrets
    salt = secrets.token_hex(16)
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100_000).hex()
"""
        result = analyzer.analyze(code, "python", "crypto.py")
        assert result.passed_security is True
        assert result.overall_score >= 60

    def test_bare_except_detected(self):
        analyzer = CodeAnalyzer()
        code = """
try:
    risky_operation()
except:
    pass
"""
        result = analyzer.analyze(code, "python", "handler.py")
        # Bare except is detected as MEDIUM anti-pattern (high_count = 0 is correct)
        assert any(i.type == IssueType.ANTI_PATTERN for i in result.issues)

    def test_todo_in_code_detected(self):
        analyzer = CodeAnalyzer()
        code = "# TODO: fix this later"
        result = analyzer.analyze(code, "python", "utils.py")
        # TODO detected as an anti-pattern issue (info or low severity)
        assert any(i.severity.value in ("info", "low") for i in result.issues)

    def test_file_too_large_detected(self):
        analyzer = CodeAnalyzer()
        code = "\n".join([f"line_{i}" for i in range(600)])
        result = analyzer.analyze(code, "python", "big.py")
        assert any(i.title == "File Too Large" for i in result.issues)

    def test_function_too_long_detected(self):
        analyzer = CodeAnalyzer()
        code = """
def do_everything():
    a = 1; b = 2; c = 3; d = 4; e = 5
    f = 6; g = 7; h = 8; i = 9; j = 10
    k = 11; l = 12; m = 13; n = 14; o = 15
""" + "\n".join([f"    x_{i} = {i}" for i in range(110)])
        result = analyzer.analyze(code, "python", "long.py")
        assert any(i.title == "Function Too Long" for i in result.issues)

    def test_xss_innerHTML_detected(self):
        analyzer = CodeAnalyzer()
        code = "element.innerHTML = user_input"
        result = analyzer.analyze(code, "javascript", "dom.js")
        assert result.high_count >= 1

    def test_mixed_case_sensitivity(self):
        analyzer = CodeAnalyzer()
        # Should not trigger on commented-out examples
        code = """
# NOTE: The old approach used string concatenation:
# query = "SELECT * FROM users WHERE name = '" + name + "'"
def safe_query(name):
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
"""
        result = analyzer.analyze(code, "python", "safe.py")
        # The real query is safe; commented one should be ignored by regex but might not be
        assert result.passed_security is True


class TestCodeComparator:
    """Tests for the CodeComparator."""

    def test_compare_returns_dict(self):
        comparator = CodeComparator()
        code = "def foo(): pass"
        result = comparator.compare(code, "python")
        assert "overall_score" in result
        assert "reference_count" in result
        assert "comparisons" in result
        assert "language" in result

    def test_compare_has_language(self):
        comparator = CodeComparator()
        result = comparator.compare("def bar(): return 1", "typescript")
        assert result["language"] == "typescript"

    def test_find_deviations_sql_injection(self):
        comparator = CodeComparator()
        code = "query = f\"SELECT * FROM users WHERE name = '{name}'\""
        deviations = comparator._find_deviations(code, "ref", "python")
        assert "f-string" in deviations.lower() or "sql" in deviations.lower()


class TestASTAnalyzer:
    """Tests for the AST-based analyzer."""

    def test_analyze_python_functions(self):
        code = """
def add(a: int, b: int) -> int:
    return a + b

async def fetch_data(url: str) -> dict:
    import urllib.request
    return {}
"""
        report = analyze_code_ast(code, "python", "math.py")
        assert len(report.functions) >= 2
        fnames = [f.name for f in report.functions]
        assert "add" in fnames
        assert "fetch_data" in fnames

    def test_complexity_scoring(self):
        code = """
def complex(x, y):
    if x > 0:
        if y > 0:
            if x > y:
                return x
            else:
                return y
    return 0
"""
        report = analyze_code_ast(code, "python", "branching.py")
        assert report.complexity_score >= 3

    def test_ast_report_has_security_hints(self):
        code = """
import os
def run_cmd(cmd):
    os.system(cmd)
"""
        report = analyze_code_ast(code, "python", "cmd.py")
        assert any("os.system" in h for h in report.security_hints)

    def test_empty_report_for_unparseable(self):
        code = "def unclosed("
        report = analyze_code_ast(code, "python", "broken.py")
        # Unparseable code → returns empty report with total_lines=0
        assert report.total_lines == 0
        assert report.functions == []

    def test_class_detection(self):
        code = """
class User:
    def __init__(self, name):
        self.name = name
    def greet(self):
        return f"Hello, {self.name}"
"""
        report = analyze_code_ast(code, "python", "user.py")
        class_names = [c.name for c in report.classes]
        assert "User" in class_names

    def test_import_detection(self):
        code = """
import os
from typing import Optional
import json as json_mod
"""
        report = analyze_code_ast(code, "python", "imports.py")
        assert len(report.imports) >= 2
        modules = [i.module for i in report.imports]
        assert "os" in modules


class TestReviewEngineIntegration:
    """Smoke tests for ReviewEngine with synthetic agent+submission."""

    def test_review_job_submission(self, tmp_path, monkeypatch):
        db = str(tmp_path / "review_engine.db")
        monkeypatch.setenv("REDFLAG_DB", db)

        # Initialize DB — import from the package (re-exported)
        from agent_registry import _init_db
        from models import AgentRegisterRequest, CodeSubmission
        from codereview.review_engine import ReviewEngine
        _init_db()

        # Register an agent
        from agent_registry import register_agent
        req = AgentRegisterRequest(name="test-agent", owner_email="test@example.com", language="python")
        agent = register_agent(req)

        # Submit code for review
        engine = ReviewEngine()
        submission = CodeSubmission(
            agent_id=agent.id,
            code="def foo(): pass",
            language="python",
            file_path="foo.py",
        )
        job = engine.submit(submission)
        assert job.id is not None
        assert job.status == "queued"


class TestGitHubClient:
    """Tests for GitHub client parsing and filtering logic."""

    def test_parse_github_url(self):
        from github_client.client import parse_github_url
        assert parse_github_url("https://github.com/torvalds/linux") == ("torvalds", "linux")
        assert parse_github_url("github.com/facebook/react.git") == ("facebook", "react")
        assert parse_github_url("https://github.com/owner/repo/blob/main/src/index.ts") == ("owner", "repo")

    def test_parse_github_url_invalid(self):
        from github_client.client import parse_github_url
        assert parse_github_url("https://gitlab.com/owner/repo") is None
        assert parse_github_url("not a url") is None

    def test_should_index_file(self):
        from github_client.client import GitHubClient
        client = GitHubClient()
        assert client.should_index_file("src/main.py") is True
        assert client.should_index_file("src/main.png") is False
        assert client.should_index_file("node_modules/lodash.js") is False
        assert client.should_index_file(".git/config") is False
        assert client.should_index_file("dist/bundle.js") is False
        assert client.should_index_file("src/main.rb") is True

    def test_detect_language(self):
        from github_client.client import GitHubClient
        client = GitHubClient()
        assert client.detect_language("main.py") == "python"
        assert client.detect_language("index.ts") == "typescript"
        assert client.detect_language("lib.rs") == "rust"
        assert client.detect_language("main.go") == "go"
        assert client.detect_language("README.md") == "markdown"  # mapped in EXT_LANGUAGE_MAP

    def test_license_filter_permissive(self):
        from github_client.client import LicenseFilter
        assert LicenseFilter.is_permissive("MIT") is True
        assert LicenseFilter.is_permissive("Apache-2.0") is True
        assert LicenseFilter.is_permissive("bsd-3-clause") is True
        assert LicenseFilter.is_permissive("GPL-3.0") is False
        assert LicenseFilter.is_permissive("") is False
        assert LicenseFilter.is_permissive("Proprietary") is False


class TestWebhookReceiver:
    """Tests for webhook receiver payload parsing."""

    def test_generic_code_payload(self):
        from webhook_receiver.webhook_receiver import GenericCodePayload
        payload = GenericCodePayload(
            agent_id="test-agent",
            files=[{"path": "main.py", "content": "def foo(): pass", "language": "python"}],
        )
        assert payload.agent_id == "test-agent"
        assert len(payload.files) == 1
        assert payload.event_type == "snapshot"

    def test_batch_submission(self):
        from webhook_receiver.webhook_receiver import BatchSubmission
        batch = BatchSubmission(
            agent_id="test-agent",
            submissions=[
                {"code": "def a(): pass", "language": "python", "file_path": "a.py"},
                {"code": "def b(): pass", "language": "python", "file_path": "b.py"},
            ],
        )
        assert len(batch.submissions) == 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])