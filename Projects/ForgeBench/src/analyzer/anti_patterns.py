# ForgeBench — Anti-Pattern Registry
"""
Core anti-pattern definitions with 27 categories covering:
- completeness (incomplete implementations)
- security (vulnerabilities)
- performance (efficiency issues)
- architecture (design anti-patterns)
- style (code quality)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal


@dataclass
class SeverityConfig:
    weight: int
    description: str


@dataclass
class AntiPattern:
    id: str
    name: str
    severity: str
    category: str
    patterns: list
    description: str
    fix: str
    references: list
    ai_specific: bool
    confidence: float = 0.85
    multi_line: bool = False
    detector: str = "generic"


@dataclass
class AntiPatternFinding:
    pattern_id: str
    pattern_name: str
    severity: str
    category: str
    file: str
    line: int
    matched_text: str
    context: str
    ai_specific: bool
    fix: str
    references: list
    confidence: float = 0.85


@dataclass
class ArchitectureViolation:
    pattern: str
    description: str
    status: Literal["GOOD", "BAD"]
    file: str
    severity: str
    recommendation: str


# ── Severity definitions ───────────────────────────────────────────────────────

SEVERITY_MAP: dict[str, SeverityConfig] = {
    "CRITICAL": SeverityConfig(weight=25, description="Exploitable, immediate risk"),
    "HIGH": SeverityConfig(weight=15, description="Likely to cause bugs or security issues"),
    "MEDIUM": SeverityConfig(weight=7, description="Performance or maintainability impact"),
    "LOW": SeverityConfig(weight=2, description="Style and convention issues"),
}

CATEGORY_COLORS: dict[str, str] = {
    "completeness": "#f97316",
    "security": "#ef4444",
    "performance": "#eab308",
    "architecture": "#8b5cf6",
    "style": "#6b7280",
}


# ── Complete Anti-Pattern Registry ────────────────────────────────────────────

ANTI_PATTERNS: list[AntiPattern] = [
    # ── COMPLETENESS ─────────────────────────────────────────────────────────
    AntiPattern(
        id="TODO_STUB",
        name="TODO / FIXME / Stub Implementation",
        severity="HIGH",
        category="completeness",
        patterns=[
            r"\b(TODO|FIXME|HACK|XXX|BUG|NOTE):\s*",
            r"\bpass\s*#.*(?:placeholder|todo|temp|temporary|implement)",
            r"return\s+None\s*#.*(?:temporary|placeholder|implement)",
            r"raise\s+NotImplementedError\b",
            r"\braise\s+NotImplemented\b",
            r"def\s+\w+\s*\([^)]*\)\s*:\s*(?:#[^\n]*\n\s*)?\s*pass\b",
        ],
        description="Empty implementation or placeholder survives into production.",
        fix="Replace with complete implementation. Add test coverage.",
        references=["CodeRabbit AI vs Human Code Report (2024)", "IEEE Spectrum: AI Code Hallucination Study"],
        ai_specific=True,
        confidence=0.95,
        detector="python",
    ),
    AntiPattern(
        id="HALLUCINATED_IMPORT",
        name="Hallucinated / Non-Existent Import",
        severity="HIGH",
        category="completeness",
        patterns=[
            r"from\s+\w+\s+import\s+\w+",
            r"^import\s+\w+(?:\.\w+)*",
        ],
        description="Import references a package that doesn't exist or is misspelled.",
        fix="Verify all imports exist on PyPI/npm/appropriate registry.",
        references=["IEEE Spectrum: AI Code Hallucination Study", "Stanford AI Code Analysis 2024"],
        ai_specific=True,
        confidence=0.70,
        detector="python",
    ),
    AntiPattern(
        id="EMPTY_HANDLER",
        name="Empty Exception Handler (pass)",
        severity="MEDIUM",
        category="completeness",
        patterns=[r"except\s*:\s*(?:#[^\n]*\n)?\s*pass\b"],
        description="Bare except with pass silently swallows errors.",
        fix="Log the exception or re-raise with context. Add specific exception types.",
        references=["CWE-390", "Python anti-patterns"],
        ai_specific=False,
        confidence=0.90,
        multi_line=True,
        detector="python",
    ),
    AntiPattern(
        id="FAKE_TEST",
        name="Fake / Tautological Test",
        severity="HIGH",
        category="completeness",
        patterns=[
            r"assert\s+True\s*==\s*True",
            r"assert\s+True\s*$",
            r"assert\s+\w+\s*,\s*['\"]",
            r"assert\s+[^,\n]+is\s+not\s+None",
            r"@pytest\.mark\.skip.*\n\s*def\s+test_",
        ],
        description="Test that always passes or mocks everything without real assertions.",
        fix="Test actual behavior: happy path, sad path, edge cases.",
        references=["xUnit Test Patterns (Meszaros)", "Google Testing Blog"],
        ai_specific=True,
        confidence=0.88,
        detector="python",
    ),
    AntiPattern(
        id="NULL_SILENCE",
        name="Missing Null / Index Guard",
        severity="HIGH",
        category="completeness",
        patterns=[
            r"\[[\s]*0[\s]*\](?!\s*[?.:])",
            r"\.split\([^)]*\)[\s]*\[[\s]*0[\s]*\]",
            r"\.get\([^)]*\)(?!\s*[?.:])",
            r"(?<!_)\[0\]\s*(?!\s*[\.a-zA-Z\(])",
        ],
        description="Accessing index 0 without checking length.",
        fix="Guard with length checks: if arr: first = arr[0].",
        references=["Null Object Pattern", "CWE-476"],
        ai_specific=True,
        confidence=0.82,
        detector="generic",
    ),
    AntiPattern(
        id="COPY_PASTE_CODE",
        name="Copy-Paste Without Adaptation",
        severity="HIGH",
        category="completeness",
        patterns=[],
        description="Identical or near-identical code blocks repeated with no adaptation.",
        fix="Extract to shared function. Use loops or data-driven approach.",
        references=["DRY: Pragmatic Programmer", "Martin Fowler Refactoring"],
        ai_specific=True,
        confidence=0.75,
        multi_line=True,
        detector="python",
    ),
    # ── SECURITY ──────────────────────────────────────────────────────────────
    AntiPattern(
        id="HARDCODED_SECRET",
        name="Hardcoded Secret / API Key",
        severity="CRITICAL",
        category="security",
        patterns=[
            r'["\']sk[-_][a-zA-Z0-9]{16,}["\']',
            r'["\']api[key_-][a-zA-Z0-9]{16,}["\']',
            r'["\']pk_live_[a-zA-Z0-9]{16,}["\']',
            r'["\']sk_test_[a-zA-Z0-9]{16,}["\']',
            r'["\']rk_live_[a-zA-Z0-9]{16,}["\']',
            r'["\']eyJ[a-zA-Z0-9_-]{10,}\b["\']',
            r'["\'](?:password|passwd|pwd|secret|token|bearer)["\']\s*[:=]\s*["\'][^"\']{8,}["\']',
            r'aws[_-]?access[_-]?key[_-]?id\s*=\s*["\'][A-Z0-9]{16,}["\']',
            r'github[_\-]?token\s*=\s*["\'][a-zA-Z0-9]{20,}["\']',
            r'xox[baprs]-[a-zA-Z0-9-]{20,}',
            r'AIza[a-zA-Z0-9_-]{20,}',
        ],
        description="Secrets embedded directly in source code.",
        fix="Use environment variables: os.environ['API_KEY'].",
        references=["CWE-798", "OWASP A07:2021"],
        ai_specific=False,
        confidence=0.95,
        detector="generic",
    ),
    AntiPattern(
        id="SQL_INJECTION_RISK",
        name="SQL String Interpolation (Injection Risk)",
        severity="CRITICAL",
        category="security",
        patterns=[
            r'\.execute\s*\(\s*f?["\']SELECT.*?\{',
            r'\.execute\s*\(\s*f?["\']INSERT.*?\{',
            r'\.execute\s*\(\s*f?["\']UPDATE.*?\{',
            r'\.execute\s*\(\s*f?["\']DELETE.*?\{',
            r'cursor\.execute\s*\(\s*["\'].*?\%s.*?["\'].*?\%\(',
            r'f"SELECT.*?\{[^}]+\}"',
            r'f"INSERT.*?\{[^}]+\}"',
            r'["\']SELECT.*?\%[(\{]',
        ],
        description="User input interpolated directly into SQL strings.",
        fix="Use parameterized queries: cursor.execute('SELECT * WHERE id = %s', (user_id,)).",
        references=["OWASP A03:2021", "CWE-89"],
        ai_specific=False,
        confidence=0.90,
        detector="python",
    ),
    AntiPattern(
        id="PATH_TRAVERSAL",
        name="Unsanitized Path Concatenation",
        severity="HIGH",
        category="security",
        patterns=[
            r'\bopen\s*\(\s*[^)]*\+[^)]*\)',
            r'\bPath\s*\([^)]*\+[^)]*\)',
            r'os\.path\.join\s*\([^)]*\+[^)]*\)',
        ],
        description="File paths constructed by concatenation. Allows path traversal attacks.",
        fix="Use pathlib and .resolve(). Validate resolved path is within expected directory.",
        references=["CWE-22", "OWASP A01:2021"],
        ai_specific=False,
        confidence=0.85,
        detector="generic",
    ),
    AntiPattern(
        id="WEAK_CRYPTO",
        name="Weak / Deprecated Crypto",
        severity="HIGH",
        category="security",
        patterns=[
            r'hashlib\.md5\s*\(',
            r'hashlib\.sha1\s*\(',
            r'DES\.new\s*\(',
            r'Blowfish\.new\s*\(',
            r'RC4\.new\s*\(',
            r'crypt\.crypt\s*\(',
            r'ssl\.wrap_socket\s*\(',
            r'ssl\.SSLv[23]\s*\(',
            r'Crypto\.Cipher\.DES\b',
        ],
        description="Using broken cryptographic primitives.",
        fix="Use hashlib.sha256, argon2/bcrypt, cryptography library for AES-GCM.",
        references=["NIST SP 800-131A", "CWE-327"],
        ai_specific=False,
        confidence=0.92,
        detector="generic",
    ),
    AntiPattern(
        id="INSECURE_TEMP",
        name="Insecure Temporary File",
        severity="MEDIUM",
        category="security",
        patterns=[
            r'NamedTemporaryFile\s*\(\s*delete\s*=\s*False\b',
            r'\bmktemp\s*\(',
        ],
        description="Race condition on temp files.",
        fix="Use NamedTemporaryFile(mode='w', delete=True).",
        references=["CWE-377"],
        ai_specific=False,
        confidence=0.88,
        detector="python",
    ),
    AntiPattern(
        id="COMMAND_INJECTION",
        name="Shell Command Injection",
        severity="CRITICAL",
        category="security",
        patterns=[
            r'os\.system\s*\(',
            r'os\.popen\s*\(',
            r'subprocess\.\w+\s*\(\s*shell\s*=\s*True',
            r'subprocess\.\w+\s*\(\s*f["\']',
            r'eval\s*\(',
            r'exec\s*\(',
        ],
        description="User-controlled input passed to shell. RCE risk.",
        fix="Use subprocess with list args (shell=False).",
        references=["CWE-78", "OWASP A03:2021"],
        ai_specific=True,
        confidence=0.90,
        detector="python",
    ),
    # ── PERFORMANCE ────────────────────────────────────────────────────────────
    AntiPattern(
        id="N_PLUS_1",
        name="N+1 Query Pattern",
        severity="HIGH",
        category="performance",
        patterns=[
            r'for\s+\w+\s+in\s+\w+[^:\n]*\n\s*[^}\n]*\.(?:find_one|find|query|select)\s*\(',
        ],
        description="Database query inside a loop.",
        fix="Batch queries: SELECT * FROM items WHERE id IN (1,2,3...).",
        references=["Hibernate N+1 Problem"],
        ai_specific=True,
        confidence=0.78,
        multi_line=True,
        detector="generic",
    ),
    AntiPattern(
        id="O_N_SQUARED",
        name="Nested Loop O(n²) or Worse",
        severity="MEDIUM",
        category="performance",
        patterns=[
            r'for\s+\w+\s+in\s+[^:\n]+:\s*[^}]*for\s+\w+\s+in\s+[^:\n]+:\s*[^}]*\.find\(',
            r'for\s+\w+\s+in\s+[^:\n]+:\s*[^}]*for\s+\w+\s+in\s+[^:\n]+:\s*[^}]*\.index\(',
        ],
        description="Nested iteration over same or related datasets.",
        fix="Use dict/set lookups O(1) instead of linear search.",
        references=["Big-O Complexity Reference"],
        ai_specific=False,
        confidence=0.80,
        multi_line=True,
        detector="generic",
    ),
    AntiPattern(
        id="STRING_CONCAT_LOOP",
        name="String Concatenation in Loop",
        severity="MEDIUM",
        category="performance",
        patterns=[
            r'\w+\s*\+=\s*["\'][^"\']*["\']',
            r'\w+\s*\+=\s*f["\'][^"\']*["\']',
        ],
        description="+= on strings inside loops. O(n²) memory.",
        fix="Use list append + ''.join().",
        references=["Effective Java Item 51"],
        ai_specific=False,
        confidence=0.85,
        detector="generic",
    ),
    AntiPattern(
        id="NO_STREAM_BATCH",
        name="Unbatched I/O Operations",
        severity="MEDIUM",
        category="performance",
        patterns=[
            r'for\s+\w+\s+in\s+\w+\s*:\s*[^}]*requests\.(get|post|put|delete)\s*\(',
            r'for\s+\w+\s+in\s+\w+\s*:\s*[^}]*axios\.(?:get|post)\s*\(',
        ],
        description="Individual HTTP calls in a loop instead of batching.",
        fix="Batch requests using asyncio.gather or ThreadPoolExecutor.",
        references=["Google SRE: Handling Overload"],
        ai_specific=True,
        confidence=0.75,
        multi_line=True,
        detector="generic",
    ),
    AntiPattern(
        id="NO_TIMEOUT",
        name="Network Call Without Timeout",
        severity="MEDIUM",
        category="performance",
        patterns=[
            r'requests\.(get|post|put|patch|delete)\s*\(\s*[^)]+\)\s*(?!\s*[,)])',
            r'urllib\d*\.\w+\.[Uu]rlopen\s*\(\s*[^)]+\)\s*(?!\s*[,)])',
            r'axios\.(?:get|post|put|delete)\s*\([^)]+\)\s*(?!\s*[,])',
            r'fetch\s*\([^)]+\)\s*(?!\s*[,)])',
        ],
        description="HTTP calls without timeout will hang indefinitely.",
        fix="Always set timeout=(connect_timeout, read_timeout).",
        references=["Google SRE: Timeouts"],
        ai_specific=False,
        confidence=0.88,
        detector="generic",
    ),
    # ── ARCHITECTURE ───────────────────────────────────────────────────────────
    AntiPattern(
        id="OVER_ENGINEERING",
        name="Over-Engineered Abstraction",
        severity="LOW",
        category="architecture",
        patterns=[
            r'class\s+\w*[Ii]nterface\w*',
            r'class\s+\w+Factory\w*',
            r'I\w+Service\b',
            r'class\s+\w+Abstract\w*',
        ],
        description="Single-use factory classes, interfaces around concrete types.",
        fix="Implement directly. Only add abstraction when you have a concrete second use case.",
        references=["Martin Fowler Refactoring", "YAGNI Principle"],
        ai_specific=True,
        confidence=0.70,
        detector="generic",
    ),
    AntiPattern(
        id="GOD_OBJECT",
        name="God Object / Feature Envy",
        severity="MEDIUM",
        category="architecture",
        patterns=[
            r'class\s+\w{50,}\b',
            r'def\s+\w{35,}\b',
            r'def\s+\w+\s*\([^)]*(?:,\s*[^)]*){17,}\)',
        ],
        description="Class or function that knows too much.",
        fix="Single Responsibility: extract into smaller cohesive units.",
        references=["SRP: Robert C. Martin"],
        ai_specific=False,
        confidence=0.78,
        detector="generic",
    ),
    AntiPattern(
        id="CIRCULAR_DEPENDENCY",
        name="Circular Import / Dependency",
        severity="MEDIUM",
        category="architecture",
        patterns=[
            r'from\s+\.\s+import.*from\s+\.\.\s+import',
            r'from\s+\.\.\s+import.*from\s+\.\s+import',
        ],
        description="Modules depend on each other forming a cycle.",
        fix="Restructure imports into a DAG.",
        references=["Acyclic Dependency Principle (Robert C. Martin)"],
        ai_specific=False,
        confidence=0.82,
        detector="python",
    ),
    AntiPattern(
        id="COPY_PASTE_REUSE",
        name="Context Blindness — Duplicated Logic",
        severity="MEDIUM",
        category="architecture",
        patterns=[],
        description="Same function/class defined multiple times at module level.",
        fix="Identify the canonical implementation. Replace duplicates with a single shared version.",
        references=["DRY: Pragmatic Programmer"],
        ai_specific=True,
        confidence=0.80,
        multi_line=True,
        detector="python",
    ),
    AntiPattern(
        id="BROKEN_REFACTOR",
        name="Incomplete Refactor / Wrong Abstraction",
        severity="HIGH",
        category="architecture",
        patterns=[
            r'class\s+\w+\s*:\s*\n\s*(?:(?!def|class)[^\n]|\n)*?(?:super\(\)|parent\.)',
        ],
        description="Incomplete abstraction after refactor.",
        fix="Complete the refactor. Test inheritance chain.",
        references=["Liskov Substitution Principle"],
        ai_specific=True,
        confidence=0.72,
        multi_line=True,
        detector="python",
    ),
    # ── STYLE ──────────────────────────────────────────────────────────────────
    AntiPattern(
        id="MAGIC_NUMBER",
        name="Magic Number / Hardcoded Literal",
        severity="LOW",
        category="style",
        patterns=[
            r'\bif\s+\w+\s*[><=!]+\s*\d{2,}\b',
            r'\bsleep\s*\(\d+\)',
            r'timeout\s*=\s*\d{3,}',
            r'LIMIT\s*=\s*\d{2,}',
            r'for\s+\w+\s+in\s+range\s*\(\s*\d+\s*\)',
            r'wait\s*\(\s*\d{2,}\s*\)',
            r'\[\s*:\s*\d+\s*\](?!\s*#:)',
        ],
        description="Numeric literals without context.",
        fix="Named constants: MAX_RETRIES=3, REQUEST_TIMEOUT_MS=5000.",
        references=["Google Style Guide: Avoid Magic Numbers"],
        ai_specific=False,
        confidence=0.78,
        detector="generic",
    ),
    AntiPattern(
        id="MEANINGLESS_NAME",
        name="Meaningless / Generic Variable Name",
        severity="LOW",
        category="style",
        patterns=[
            r'\bdata\b(?!\s*[=\(])',
            r'\bresult\b(?!\s*[=\(])',
            r'\binfo\b(?!\s*[=\(])',
            r'\bitem\b(?!\s*[=\(])',
            r'\bobj\b(?!\s*[=\(])',
            r'\btemp\b(?!\s*[=\(])',
            r'\bstuff\b(?!\s*[=\(])',
            r'\bmanager\b(?!\s*[=\(])',
            r'\bhandle\b(?!\s*[=\(])',
            r'\bval\b(?!\s*[=\(])',
        ],
        description="Names like 'data', 'result', 'temp' convey no meaning.",
        fix="Use domain-driven names: user_record, order_items, auth_token.",
        references=["Clean Code: Meaningful Names (Robert C. Martin)"],
        ai_specific=True,
        confidence=0.72,
        detector="generic",
    ),
    AntiPattern(
        id="DEAD_CODE",
        name="Dead Code / Unused Import",
        severity="LOW",
        category="style",
        patterns=[
            r'^import\s+\w+\s*$(?!\s*#)',
            r'^from\s+\S+\s+import\s+\S+\s*$',
        ],
        description="Imported modules never referenced, functions never called.",
        fix="Delete unused code. Enable linter rules (pyflakes).",
        references=["Lava Flow code smell (Steve McConnell)", "CWE-561"],
        ai_specific=True,
        confidence=0.80,
        detector="generic",
    ),
    AntiPattern(
        id="TYPE_ANY_CAST",
        name="Type Workaround / as any",
        severity="MEDIUM",
        category="style",
        patterns=[
            r'\bas\s+any\b',
            r'#\s*type:\s*ignore',
            r'@SuppressWarnings',
            r'@ts-ignore',
            r'@ts-expect-error',
            r'Cast<any>\(',
            r':\s*Any\b',
        ],
        description="Type checker silenced rather than mismatch fixed.",
        fix="Fix the type mismatch at the source.",
        references=["TypeScript Handbook"],
        ai_specific=True,
        confidence=0.88,
        detector="generic",
    ),
    AntiPattern(
        id="INCONSISTENT_PATTERNS",
        name="Inconsistent Formatting / Naming",
        severity="LOW",
        category="style",
        patterns=[
            r'(?<!_)_[a-z][A-Z]',
            r'\b[A-Z][a-z]+[A-Z]\w*\b',
        ],
        description="Mixing snake_case, camelCase, PascalCase.",
        fix="Apply consistent naming convention. Use linter/formatter.",
        references=["PEP8 Style Guide"],
        ai_specific=False,
        confidence=0.65,
        detector="generic",
    ),
    AntiPattern(
        id="UNNECESSARY_IF_TRUE",
        name="Unnecessary Conditional (`if True:`)",
        severity="LOW",
        category="style",
        patterns=[
            r'\bif\s+True\s*:\b',
            r'\bif\s+False\s*:\b',
            r'\bif\s+1\s*==\s*1\b',
        ],
        description="Constant condition that always evaluates the same way.",
        fix="Remove the conditional.",
        references=["Python anti-patterns"],
        ai_specific=True,
        confidence=0.90,
        detector="generic",
    ),
]


PATTERN_MAP: dict[str, AntiPattern] = {p.id: p for p in ANTI_PATTERNS}


def get_pattern_by_id(pattern_id: str) -> AntiPattern | None:
    return PATTERN_MAP.get(pattern_id)


def get_patterns_by_category(category: str) -> list[AntiPattern]:
    return [p for p in ANTI_PATTERNS if p.category == category]


def get_patterns_by_severity(severity: str) -> list[AntiPattern]:
    return [p for p in ANTI_PATTERNS if p.severity == severity]


def get_ai_specific_patterns() -> list[AntiPattern]:
    return [p for p in ANTI_PATTERNS if p.ai_specific]


def get_all_categories() -> list[str]:
    return sorted({p.category for p in ANTI_PATTERNS})


def get_all_severities() -> list[str]:
    return ["CRITICAL", "HIGH", "MEDIUM", "LOW"]