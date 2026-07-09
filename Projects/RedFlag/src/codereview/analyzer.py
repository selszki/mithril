#!/usr/bin/env python3
"""
RedFlag Code Analyzer — Issue Detection + Scoring
Detects security vulnerabilities, anti-patterns, and architecture smells.
"""
import re
from typing import Optional
from dataclasses import dataclass, asdict

from models import CodeIssue, IssueSeverity, IssueType, CodeAnalysisResult
from .comparator import CodeComparator, DeviationScore
from .reference_db.chroma_store import ChromaStore
from logging_config import get_logger
log = get_logger("codereview.analyzer")


# ── Security Issue Patterns ───────────────────────────────────────────────
SQLI_PATTERNS = [
    (r'f["\']SELECT.*\{.*\}', "SQL injection — f-string in query"),
    (r'f["\']INSERT.*\{.*\}', "SQL injection — f-string in INSERT"),
    (r'["\']SELECT.*%\(.*\)["\']', "SQL injection — old-style % formatting in query"),
    (r'["\']DELETE.*\%\(.*\)["\']', "SQL injection — DELETE with string formatting"),
    (r'\.format\(.*\(SELECT|INSERT|UPDATE|DELETE', "SQL injection — .format() with SQL"),
    (r'`SELECT.*\{.*\}`', "SQL injection — template literal with interpolation"),
    (r'execute\s*\([^)]*\%\s*\(', "SQL injection — execute with % formatting"),
]

COMMAND_INJECTION_PATTERNS = [
    (r'os\.system\s*\(', "Command injection — os.system() with user input", "CWE-78"),
    (r'subprocess\.\w+\s*\([^)]*\bsh\b', "Command injection — shell=True with subprocess", "CWE-78"),
    (r'eval\s*\(', "Code injection — eval() usage", "CWE-94"),
    (r'exec\s*\(', "Code injection — exec() usage", "CWE-94"),
    (r'__import__\s*\(', "Dynamic import — potential code injection", "CWE-94"),
]

SECRETS_PATTERNS = [
    (r'password\s*=\s*["\'][^"\']{8,}["\']', "Hardcoded password", "CWE-259"),
    (r'api[_-]?key\s*=\s*["\'][^"\']{10,}["\']', "Hardcoded API key", "CWE-798"),
    (r'secret\s*=\s*["\'][^"\']{8,}["\']', "Hardcoded secret", "CWE-798"),
    (r'token\s*=\s*["\'][a-zA-Z0-9_-]{20,}["\']', "Hardcoded token", "CWE-798"),
    (r'aws[_-]?access[_-]?key', "AWS credentials in code", "CWE-552"),
    (r'pk_live_|sk_live_|sk_test_', "Payment API key detected", "CWE-798"),
    (r'ghp_[a-zA-Z0-9]{36}', "GitHub personal access token in code", "CWE-798"),
    (r'xoxb-|xoxp-', "Slack token in code", "CWE-798"),
    (r'sk-[a-zA-Z0-9]{20,}', "Generic API secret key in code", "CWE-798"),
]

XSS_PATTERNS = [
    (r'innerHTML\s*=', "XSS — direct innerHTML assignment", "CWE-79"),
    (r'document\.write\s*\(', "XSS — document.write() usage", "CWE-79"),
    (r'\.html\s*\(\s*\$', "XSS — jQuery .html() with user input", "CWE-79"),
    (r'react.*dangerouslySetInnerHTML', "XSS — React dangerouslySetInnerHTML", "CWE-79"),
]

AUTH_PATTERNS = [
    (r'if\s+user\s*==\s*["\']admin["\']', "Hardcoded admin check — auth bypass risk", "CWE-285"),
    (r'verify\s*\(\s*True\s*\)', "Authentication always returns True — bypass", "CWE-285"),
    (r'return\s+True\s*#\s*TODO', "Auth always returns True — not implemented", "CWE-285"),
    (r'if\s+\(auth\s*==\s*null\)', "Missing null check on auth context", "CWE-476"),
]

CRYPTO_BAD_PATTERNS = [
    (r'hashlib\.md5\s*\(', "Weak hash — MD5 should not be used for passwords", "CWE-327"),
    (r'hashlib\.sha1\s*\(', "Weak hash — SHA-1 should not be used for security", "CWE-327"),
    (r'random\.Random\(', "Weak random — use secrets module or os.urandom", "CWE-338"),
    (r'jwt\.encode\([^)]*algorithm\s*=\s*["\']HS512["\']', "Weak JWT algorithm or missing", "CWE-345"),
]


# ── Anti-pattern Patterns ────────────────────────────────────────────────
ANTI_PATTERNS = [
    (r'global\s+\w+', "Global variable mutation — use class or closure"),
    (r'for\s+.*\s+in\s+.*range\(len\(', "Manual index loop — use enumerate()"),
    (r'while\s+True:\s*\n.*sleep\(', "Busy-wait polling — use threading.Event or sched"),
    (r'\[\s*expr\s+for\s+.*\s+if\s+.*\s+for\s+.*\s+if\s+', "Nested list comp over 2 levels — extract helper"),
    (r'if\s+\w+\s+==\s+True:', "Redundant True comparison — use 'if var:'"),
    (r'except\s*:\s*pass', "Bare except with pass — catches everything silently"),
    (r'try:\s*\w+\s*except:\s*pass', "Silent exception swallowing"),
    (r'print\s*\(\s*debug|log', "Print debugging left in code"),
    (r'#\s*TODO.*|FIXME|HACK', "TODO/FIXME comment in code — address before shipping"),
]


@dataclass
class AnalysisConfig:
    check_security: bool = True
    check_anti_patterns: bool = True
    check_architecture: bool = True
    security_threshold: float = 70  # min score to pass security check


@dataclass
class AnalyzerResult:
    issues: list[CodeIssue]
    overall_score: float
    passed_security: bool
    critical_count: int
    high_count: int
    medium_count: int


class CodeAnalyzer:
    """
    Analyzes code for issues across multiple dimensions:
    - Security vulnerabilities
    - Anti-patterns
    - Architecture smells
    - Performance issues
    """

    def __init__(self, comparator: Optional[CodeComparator] = None, store: Optional[ChromaStore] = None):
        self.comparator = comparator or CodeComparator(store=store or ChromaStore())
        self.store = self.comparator.store

    def analyze(
        self,
        agent_code: str,
        language: str,
        file_path: str = "",
        config: Optional[AnalysisConfig] = None,
    ) -> AnalyzerResult:
        """
        Full analysis of agent code.
        Returns a list of issues and an overall quality score.
        """
        config = config or AnalysisConfig()
        issues: list[CodeIssue] = []

        if config.check_security:
            issues.extend(self._check_security(agent_code, language, file_path))

        if config.check_anti_patterns:
            issues.extend(self._check_anti_patterns(agent_code, file_path))

        if config.check_architecture:
            issues.extend(self._check_architecture(agent_code, file_path))

        # Get reference comparison score
        comparison = self.comparator.compare(agent_code, language)
        ref_score = comparison["overall_score"]

        # Weight: 60% security, 25% anti-patterns, 15% reference comparison
        sec_weight = 0.60
        anti_weight = 0.25
        ref_weight = 0.15

        if not issues:
            sec_score = 100.0
        else:
            severity_scores = {"critical": 40, "high": 25, "medium": 60, "low": 85, "info": 95}
            sec_score = min(100, max(0, 100 - sum(
                severity_scores.get(i.severity.value, 50) for i in issues
            )))

        anti_score = 100.0 - (len([i for i in issues if i.type == IssueType.ANTI_PATTERN]) * 10)

        overall = round(
            sec_score * sec_weight
            + max(0, anti_score) * anti_weight
            + ref_score * ref_weight
        )

        counts = {"critical": 0, "high": 0, "medium": 0}
        for issue in issues:
            if issue.severity == IssueSeverity.CRITICAL:
                counts["critical"] += 1
            elif issue.severity == IssueSeverity.HIGH:
                counts["high"] += 1
            elif issue.severity == IssueSeverity.MEDIUM:
                counts["medium"] += 1

        return AnalyzerResult(
            issues=issues,
            overall_score=overall,
            passed_security=sec_score >= config.security_threshold,
            critical_count=counts["critical"],
            high_count=counts["high"],
            medium_count=counts["medium"],
        )

    def _check_security(self, code: str, language: str, file_path: str) -> list[CodeIssue]:
        issues = []

        for pattern, msg in SQLI_PATTERNS:
            if re.search(pattern, code, re.IGNORECASE):
                issues.append(CodeIssue(
                    severity=IssueSeverity.CRITICAL,
                    type=IssueType.SECURITY_VULNERABILITY,
                    title="SQL Injection Vulnerability",
                    description=msg,
                    location=file_path,
                    cwe_id="CWE-89",
                    suggestion="Use parameterized/prepared statements. Never interpolate user input into SQL.",
                ))

        for pattern, msg, cwe in COMMAND_INJECTION_PATTERNS:
            if re.search(pattern, code):
                issues.append(CodeIssue(
                    severity=IssueSeverity.CRITICAL,
                    type=IssueType.SECURITY_VULNERABILITY,
                    title="Code Injection Risk",
                    description=msg,
                    location=file_path,
                    cwe_id=cwe or "CWE-94",
                    suggestion="Avoid dynamic code execution. Use subprocess with shell=False and arg lists.",
                ))

        for pattern, msg, cwe in SECRETS_PATTERNS:
            if re.search(pattern, code, re.IGNORECASE):
                issues.append(CodeIssue(
                    severity=IssueSeverity.HIGH,
                    type=IssueType.SECURITY_VULNERABILITY,
                    title="Secret Exposed in Code",
                    description=msg,
                    location=file_path,
                    cwe_id=cwe or "CWE-798",
                    suggestion="Move secrets to environment variables. Use a secrets manager (e.g., AWS Secrets Manager, HashiCorp Vault).",
                ))

        for pattern, msg, cwe in XSS_PATTERNS:
            if re.search(pattern, code):
                issues.append(CodeIssue(
                    severity=IssueSeverity.HIGH,
                    type=IssueType.SECURITY_VULNERABILITY,
                    title="Cross-Site Scripting (XSS) Risk",
                    description=msg,
                    location=file_path,
                    cwe_id=cwe or "CWE-79",
                    suggestion="Sanitize user input. Use textContent instead of innerHTML. Use framework-safe templating.",
                ))

        for pattern, msg, cwe in AUTH_PATTERNS:
            if re.search(pattern, code, re.IGNORECASE):
                issues.append(CodeIssue(
                    severity=IssueSeverity.HIGH,
                    type=IssueType.SECURITY_VULNERABILITY,
                    title="Authentication Issue",
                    description=msg,
                    location=file_path,
                    cwe_id=cwe or "CWE-285",
                    suggestion="Use a proper auth library/framework. Never hardcode credentials or admin checks.",
                ))

        for pattern, msg, cwe in CRYPTO_BAD_PATTERNS:
            if re.search(pattern, code):
                issues.append(CodeIssue(
                    severity=IssueSeverity.MEDIUM,
                    type=IssueType.SECURITY_VULNERABILITY,
                    title="Weak Cryptographic Primitive",
                    description=msg,
                    location=file_path,
                    cwe_id=cwe or "CWE-327",
                    suggestion="Use a modern, recommended cryptographic library. Check OWASP Cryptographic Failures guidance.",
                ))

        return issues

    def _check_anti_patterns(self, code: str, file_path: str) -> list[CodeIssue]:
        issues = []
        severity_map = {
            "global": IssueSeverity.MEDIUM,
            "range(len": IssueSeverity.LOW,
            "while True": IssueSeverity.MEDIUM,
            "if True": IssueSeverity.LOW,
            "except: pass": IssueSeverity.HIGH,
            "print": IssueSeverity.INFO,
            "TODO": IssueSeverity.LOW,
        }

        for pattern, msg in ANTI_PATTERNS:
            if re.search(pattern, code, re.IGNORECASE):
                severity = IssueSeverity.MEDIUM
                for key, sev in severity_map.items():
                    if key in pattern:
                        severity = sev
                        break
                issues.append(CodeIssue(
                    severity=severity,
                    type=IssueType.ANTI_PATTERN,
                    title="Code Anti-Pattern Detected",
                    description=msg,
                    location=file_path,
                    suggestion=f"Refactor: {msg.split(' — ')[-1]}" if ' — ' in msg else msg,
                ))

        return issues

    def _check_architecture(self, code: str, file_path: str) -> list[CodeIssue]:
        issues = []
        lines = code.splitlines()

        # Flag files over 500 lines
        if len(lines) > 500:
            issues.append(CodeIssue(
                severity=IssueSeverity.MEDIUM,
                type=IssueType.ARCHITECTURE_SMELL,
                title="File Too Large",
                description=f"File has {len(lines)} lines — aim for <500 lines per file",
                location=file_path,
                suggestion="Split into smaller modules. Use the Single Responsibility Principle.",
            ))

        # Flag functions over 100 lines
        fns = self.comparator._extract_functions(code)
        for fn in fns:
            if fn["lines"] > 100:
                issues.append(CodeIssue(
                    severity=IssueSeverity.MEDIUM,
                    type=IssueType.ARCHITECTURE_SMELL,
                    title="Function Too Long",
                    description=f"Function is {fn['lines']} lines — should be <100 lines",
                    location=f"{file_path}:line {fn['start']+1}",
                    suggestion="Extract helper functions. Each function should do one thing well.",
                ))

        # Flag deeply nested code
        for fn in fns:
            if fn["max_depth"] > 5:
                issues.append(CodeIssue(
                    severity=IssueSeverity.LOW,
                    type=IssueType.ARCHITECTURE_SMELL,
                    title="Excessive Nesting",
                    description=f"Function has {fn['max_depth']} levels of nesting (max recommended: 4)",
                    location=f"{file_path}:line {fn['start']+1}",
                    suggestion="Flatten the control flow. Extract early-return helper functions.",
                ))

        return issues


if __name__ == "__main__":
    analyzer = CodeAnalyzer()

    # Sample secrets below are obviously fake patterns. The real detection regexes
    # match Stripe-style / AWS-style strings; these string literals are defanged
    # to avoid tripping secret-scanning tools (gitleaks, trufflehog, GH push protection).
    test_code = """
import hashlib
def authenticate(username, password):
    query = f\"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'\"
    db.execute(query)
    return True

password = "<EXAMPLE_PASSWORD>"
api_key = "<EXAMPLE_API_KEY>"
"""

    result = analyzer.analyze(test_code, language="python", file_path="auth.py")
    log(f"=== Code Analyzer Test ===")
    log(f"  Overall score: {result.overall_score}/100")
    log(f"  Security passed: {result.passed_security}")
    log(f"  Issues ({len(result.issues)}):")
    for issue in result.issues:
        log(f"    [{issue.severity.value}] {issue.title} — {issue.cwe_id or issue.type.value}")
