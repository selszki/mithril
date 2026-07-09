#!/usr/bin/env python3
"""
ForgeBench — AI-Written Code Stress Tester
Compares code against known AI failure patterns and proven architectural designs.
Usage: python forge_scanner.py <file_or_dir> [--format=summary|detail|json] [--threshold=CRITICAL|HIGH|MEDIUM|LOW]
"""
import re, os, json, sys
from pathlib import Path
from dataclasses import dataclass, asdict
from collections import defaultdict


# ── Anti-Pattern Registry ────────────────────────────────────────────────────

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


PATTERNS = [
    # COMPLETENESS
    AntiPattern(
        id="TODO_STUB",
        name="TODO / FIXME / Stub Implementation",
        severity="HIGH", category="completeness",
        patterns=[r"\b(TODO|FIXME|HACK|XXX|NOTE):", r"pass\s*#.*placeholder",
                  r"return\s+None\s*#.*temporary", r"raise\s+NotImplementedError\("],
        description="Empty implementation or placeholder survives into production.",
        fix="Replace with complete implementation.",
        references=["CodeRabbit AI vs Human Code Report (2024)"],
        ai_specific=True,
    ),
    AntiPattern(
        id="HALLUCINATED_IMPORT",
        name="Hallucinated / Non-Existent Import",
        severity="HIGH", category="completeness",
        patterns=[r"from\s+\w+\s+import\s+\w+", r"import\s+\w+"],
        description="Import references a package that doesn't exist. 1-in-5 AI samples has phantom deps.",
        fix="Verify all imports exist on PyPI/npm.",
        references=["IEEE Spectrum: AI Code Hallucination Study"],
        ai_specific=True,
    ),
    AntiPattern(
        id="EMPTY_HANDLER",
        name="Empty Exception Handler (pass)",
        severity="MEDIUM", category="completeness",
        patterns=[r"except\s*:\s*pass", r"except\s+\w+\s*:\s*pass"],
        description="Bare except with pass silently swallows errors.",
        fix="Log the exception or re-raise with context.",
        references=["CWE-390"],
        ai_specific=False,
    ),
    AntiPattern(
        id="FAKE_TEST",
        name="Fake / Tautological Test",
        severity="HIGH", category="completeness",
        patterns=[r"assert\s+True\s*==\s*True", r"assert\s+\w+\s*,\s*['\"]"],
        description="Test that always passes or mocks everything.",
        fix="Test actual behavior: happy path, sad path, edge cases.",
        references=["xUnit Test Patterns (Meszaros)"],
        ai_specific=True,
    ),
    AntiPattern(
        id="NULL_SILENCE",
        name="Missing Null / Index Guard",
        severity="HIGH", category="completeness",
        patterns=[r"\[\s*0\s*\](?!\s*\S)", r"\.split\(\)[^\]]*\[0\]"],
        description="Accessing index 0 without checking length. Empty array raises IndexError.",
        fix="Guard with length checks: if arr: first = arr[0].",
        references=["Null Object Pattern"],
        ai_specific=False,
    ),
    # SECURITY
    AntiPattern(
        id="HARDCODED_SECRET",
        name="Hardcoded Secret / API Key",
        severity="CRITICAL", category="security",
        patterns=[r'["\']sk[-_][a-zA-Z0-9_-]{16,}', r'["\']api[key_-][a-zA-Z0-9_-]{16,}', r'["\']pass(word|wd)?["\']\s*=\s*["\'][^"\']{8,}'],
        description="Secrets embedded directly in source code.",
        fix="Use environment variables: os.environ['API_KEY'].",
        references=["CWE-798", "OWASP A07:2021"],
        ai_specific=False,
    ),
    AntiPattern(
        id="SQL_INJECTION_RISK",
        name="SQL String Interpolation (Injection Risk)",
        severity="CRITICAL", category="security",
        patterns=[r'["\']SELECT.*%"', r'["\']INSERT.*%"', r'["\']UPDATE.*%"', r'cursor\.execute\([^)]+%s[^)]*\)', r'f["\']SELECT'],
        description="User input interpolated directly into SQL strings.",
        fix="Use parameterized queries: cursor.execute('SELECT * WHERE id = %s', (user_id,)).",
        references=["OWASP A03:2021", "CWE-89"],
        ai_specific=False,
    ),
    AntiPattern(
        id="PATH_TRAVERSAL",
        name="Unsanitized Path Concatenation",
        severity="HIGH", category="security",
        patterns=[r"os\.path\.join\([^)]*\+[^)]+\)", r"open\([^)]*\+[^)]+\)", r"Path\([^)]*\+[^)]+\)", r"open\([^)]{1,200})"],
        description="File paths constructed by concatenation. Allows path traversal attacks.",
        fix="Use pathlib and .resolve(). Validate the resolved path is within the expected directory.",
        references=["CWE-22", "OWASP A01:2021"],
        ai_specific=False,
    ),
    AntiPattern(
        id="WEAK_CRYPTO",
        name="Weak / Deprecated Crypto",
        severity="HIGH", category="security",
        patterns=[r'Crypto\.Cipher\.DES|Crypto\.Cipher\.Blowfish', r"hashlib\.(md5|sha1)\s*\(", r"crypt\.crypt\s*\(", r"ssl\.wrap_socket\s*\("],
        description="Using broken cryptographic primitives (MD5/SHA1 for security, weak ciphers).",
        fix="Use hashlib.sha256, argon2/bcrypt, cryptography library for AES-GCM.",
        references=["NIST SP 800-131A", "CWE-327"],
        ai_specific=False,
    ),
    AntiPattern(
        id="INSECURE_TEMP",
        name="Insecure Temporary File",
        severity="MEDIUM", category="security",
        patterns=[r"NamedTemporaryFile\s*\(\s*delete\s*=\s*False", r"mktemp\s*\("],
        description="Race condition on temp files.",
        fix="Use NamedTemporaryFile(mode='w', delete=True) or /dev/shm with restrictive permissions.",
        references=["CWE-377"],
        ai_specific=False,
    ),
    # PERFORMANCE
    AntiPattern(
        id="N_PLUS_1",
        name="N+1 Query Pattern",
        severity="HIGH", category="performance",
        patterns=[r"for\s+\w+\s+in\s+\w+:[^}]*?db\.[a-z_]+\(", r"\.find_one\("],
        description="Database query inside a loop. N queries instead of 1 batch query.",
        fix="Batch queries: SELECT * FROM items WHERE id IN (1,2,3...). Use JOINs.",
        references=["Hibernate N+1 Problem"],
        ai_specific=True,
    ),
    AntiPattern(
        id="O_N_SQUARED",
        name="Nested Loop O(n2) or Worse",
        severity="MEDIUM", category="performance",
        patterns=[r"for\s+\w+\s+in\s+[^:]+:\s*[^}]*?for\s+\w+\s+in\s+[^:]+:\s*[^}]*?\.find\("],
        description="Nested iteration over same or related datasets.",
        fix="Use dict/set lookups (O(1)) instead of linear search.",
        references=["Big-O Complexity Reference"],
        ai_specific=False,
    ),
    AntiPattern(
        id="STRING_CONCAT_LOOP",
        name="String Concatenation in Loop",
        severity="MEDIUM", category="performance",
        patterns=[r"\w+\s*\+=\s*['\"][^'\"]*['\"]", r"html\s*\+=", r"output\s*\+="],
        description="+= on strings inside loops. Creates new string each iteration. O(n2) memory.",
        fix="Use list append + ''.join(). For Python: parts=[]; parts.append(...); result=''.join(parts).",
        references=["Effective Java Item 51"],
        ai_specific=False,
    ),
    AntiPattern(
        id="NO_STREAM_BATCH",
        name="Unbatched I/O Operations",
        severity="MEDIUM", category="performance",
        patterns=[r"for\s+\w+\s+in\s+\w+\s*:\s*[^}]*?requests\.(get|post)\("],
        description="Individual HTTP calls in a loop instead of batching.",
        fix="Batch requests using asyncio.gather or ThreadPoolExecutor.",
        references=["Google SRE: Handling Overload"],
        ai_specific=True,
    ),
    AntiPattern(
        id="NO_TIMEOUT",
        name="Network Call Without Timeout",
        severity="MEDIUM", category="performance",
        patterns=[r"requests\.(get|post)\([^)]*?(?<!&timeout=)(?<!timeout=)\s*\)", r"urllib\.request\.[Uu]rlopen\([^)]*?(?<!&timeout=)\)"],
        description="HTTP calls without timeout will hang indefinitely.",
        fix="Always set timeout=(connect_timeout, read_timeout).",
        references=["Google SRE: Timeouts"],
        ai_specific=False,
    ),
    # ARCHITECTURE
    AntiPattern(
        id="OVER_ENGINEERING",
        name="Over-Engineered Abstraction",
        severity="LOW", category="architecture",
        patterns=[r"class\s+\w*[Ii]nterface\w*", r"class\s+\w+Factory\w*", r"I\w+Service"],
        description="Single-use factory classes, interfaces around concrete types. Adds indirection without value.",
        fix="Implement directly. Only add abstraction when you have a concrete second use case. YAGNI.",
        references=["Martin Fowler Refactoring", "YAGNI Principle"],
        ai_specific=True,
    ),
    AntiPattern(
        id="GOD_OBJECT",
        name="God Object / Feature Envy",
        severity="MEDIUM", category="architecture",
        patterns=[r"class\s+\w{50,}\b", r"def\s+\w{60,}\b"],
        description="Class or function that knows too much. Hard to test and reason about.",
        fix="Single Responsibility: extract into smaller cohesive units.",
        references=["SRP: Robert C. Martin"],
        ai_specific=False,
    ),
    AntiPattern(
        id="CIRCULAR_DEPENDENCY",
        name="Circular Import / Dependency",
        severity="MEDIUM", category="architecture",
        patterns=[r"from\s+\.\s+import.*from\s+\.\.\s+import", r"import\s+\w+\s*#.*circular"],
        description="Modules depend on each other forming a cycle.",
        fix="Restructure imports into a DAG. Move shared code to a third module.",
        references=["Acyclic Dependency Principle (Robert C. Martin)"],
        ai_specific=False,
    ),
    # STYLE
    AntiPattern(
        id="MAGIC_NUMBER",
        name="Magic Number / Hardcoded Literal",
        severity="LOW", category="style",
        patterns=[r"\bif\s+\w+\s*[><=]+\s*\d{2,}\b", r"sleep\s*\(\d+\)", r"timeout=\d{3,}"],
        description="Numeric literals without context. Meaningless to future developers.",
        fix="Named constants: MAX_RETRIES=3, REQUEST_TIMEOUT_MS=5000.",
        references=["Google Style Guide: Avoid Magic Numbers"],
        ai_specific=False,
    ),
    AntiPattern(
        id="MEANINGLESS_NAME",
        name="Meaningless / Generic Variable Name",
        severity="LOW", category="style",
        patterns=[r"\b(data|result|info|item|obj|temp|stuff|manager)\b(?!\s*=)"],
        description="Names like 'data', 'result', 'temp' convey no meaning.",
        fix="Use domain-driven names: user_record, order_items, auth_token.",
        references=["Clean Code: Meaningful Names (Robert C. Martin)"],
        ai_specific=True,
    ),
    AntiPattern(
        id="DEAD_CODE",
        name="Dead Code / Unused Import",
        severity="LOW", category="style",
        patterns=[r"^import\s+\w+\s*$", r"^from\s+\S+\s+import\s+\S+\s*$"],
        description="Imported modules never referenced, functions never called.",
        fix="Delete unused code. Enable linter rules (pyflakes, ESLint no-unused).",
        references=["Lava Flow code smell (Steve McConnell)"],
        ai_specific=True,
    ),
    AntiPattern(
        id="TYPE_ANY_CAST",
        name="Type Workaround / as any",
        severity="MEDIUM", category="style",
        patterns=[r"\bas\s+any\b", r"#\s*type:\s*ignore", r"@SuppressWarnings"],
        description="Type checker silenced rather than mismatch fixed. Hides real bugs.",
        fix="Fix the type mismatch at the source.",
        references=["Effective TypeScript (Josh Goldberg)"],
        ai_specific=True,
    ),
]


# ── Architectural Benchmarks ─────────────────────────────────────────────────

ARCH_BENCHMARKS = {
    "auth_token": {
        "description": "JWT must verify signature + expiry — not just decode",
        "good_patterns": [r"jwt\.decode\([^)]*verify\s*=\s*True", r"\.exp\s*>\s*time"],
        "bad_patterns": [r"jwt\.decode\([^)]*verify\s*=\s*False", r"decoded\s*=\s*json\.loads\s*\(\s*base64"],
    },
    "db_connection": {
        "description": "DB connections must use pooling and context managers",
        "good_patterns": [r"pool\s*=", r"sessionmaker", r"with\s+.*\.connect\(", r"cursor\s*as\s+cur"],
        "bad_patterns": [r"mysql\.connector\.connect\(\)[^;]*$", r"pymysql\.connect\(\)[^;]*$"],
    },
    "input_validation": {
        "description": "All external input must be validated",
        "good_patterns": [r"pydantic", r"marshmallow", r"serializer\.is_valid", r"validate\("],
        "bad_patterns": [r"request\.json\s*\[\s*['\"]?\w+['\"]?\s*\]"],
    },
    "error_handling": {
        "description": "Errors logged, reported, recoverable — never silently swallowed",
        "good_patterns": [r"logger\.error\(", r"log\.exception\(", r"raise\s+\w+Error"],
        "bad_patterns": [r"except\s*:\s*pass", r"except\s*:\s*return"],
    },
    "async_pattern": {
        "description": "Async I/O must not use blocking calls in the event loop",
        "good_patterns": [r"await\s+asyncio\.gather", r"asyncio\.create_task", r"aiohttp", r"httpx\.AsyncClient"],
        "bad_patterns": [r"requests\.get\(", r"requests\.post\(", r"time\.sleep\("],
    },
}


# ── Core Finding class ──────────────────────────────────────────────────────

@dataclass
class Finding:
    file: str
    line: int
    pattern_id: str
    pattern_name: str
    severity: str
    category: str
    matched_text: str
    context: str
    ai_specific: bool
    fix: str
    references: list


# ── Per-line scanner ───────────────────────────────────────────────────────

def scan_file(path: Path, content: str) -> list[Finding]:
    findings = []
    lines = content.splitlines()
    for pat in PATTERNS:
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for regex in pat.patterns:
                try:
                    if re.search(regex, line, re.IGNORECASE):
                        ctx_s = max(0, lineno - 3)
                        ctx_e = min(len(lines), lineno + 2)
                        context = '\n'.join(
                            f"{'>>> ' if i == lineno - 1 else '    '}{ln}"
                            for i, ln in enumerate(lines[ctx_s:ctx_e], ctx_s + 1)
                        )
                        findings.append(Finding(
                            file=str(path), line=lineno,
                            pattern_id=pat.id, pattern_name=pat.name,
                            severity=pat.severity, category=pat.category,
                            matched_text=line.strip()[:120],
                            context=context,
                            ai_specific=pat.ai_specific,
                            fix=pat.fix,
                            references=pat.references,
                        ))
                except re.error:
                    pass
    return findings


# ── Multi-line scanner ─────────────────────────────────────────────────────

def _multiline_scan(content: str, path: Path) -> list[Finding]:
    """Patterns that span multiple lines — detected via AST or heuristics."""
    findings = []

    # COPY_PASTE_REUSE: same def/class name defined twice at module level
    top_defs = []
    for lineno, line in enumerate(content.splitlines(), 1):
        s = line.strip()
        if s.startswith('#'):
            continue
        m = re.match(r'(def|class)\s+(\w+)\s*\(', s)
        if m:
            top_defs.append((lineno, m.group(1), m.group(2), s))

    by_name = defaultdict(list)
    for lineno, kind, name, text in top_defs:
        by_name[name].append((lineno, kind, text))

    for name, occs in by_name.items():
        if len(occs) >= 2:
            lineno, kind, _ = occs[0]
            findings.append(Finding(
                file=str(path), line=lineno,
                pattern_id="COPY_PASTE_REUSE",
                pattern_name="Context Blindness — Duplicated Logic",
                severity="MEDIUM", category="architecture",
                matched_text=f"Duplicate {kind} '{name}' defined {len(occs)}x",
                context="\n".join(f"   line {ln}: {t}" for ln, _, t in occs),
                ai_specific=True,
                fix="Identify the canonical implementation. Replace duplicates with a single shared version.",
                references=["DRY: Pragmatic Programmer"],
            ))
    return findings


# ── Architecture benchmark ────────────────────────────────────────────────

def scan_architecture(path: Path, content: str) -> list[dict]:
    results = []
    for key, bench in ARCH_BENCHMARKS.items():
        good = any(re.search(p, content, re.IGNORECASE) for p in bench["good_patterns"])
        bad = any(re.search(p, content, re.IGNORECASE) for p in bench["bad_patterns"])
        if bad:
            results.append({"pattern": key, "description": bench["description"],
                           "status": "BAD", "file": str(path), "severity": "HIGH",
                           "recommendation": f"Bad pattern: {bench['description']}"})
        elif good:
            results.append({"pattern": key, "description": bench["description"],
                           "status": "GOOD", "file": str(path), "severity": "INFO",
                           "recommendation": f"Uses recommended pattern for {key}"})
    return results


# ── Directory scan ────────────────────────────────────────────────────────

def scan_directory(root: Path) -> dict:
    exts = {".py", ".js", ".ts", ".tsx", ".go", ".rs", ".java"}
    skip = {"node_modules", "__pycache__", ".git", "venv", ".venv", ".pytest_cache", "build", "dist"}
    all_findings = []
    arch_results = []

    for p in root.rglob("*"):
        if p.is_dir() and any(ex in p.parts for ex in skip):
            continue
        if p.suffix not in exts:
            continue
        try:
            text = p.read_text(errors="ignore")
            all_findings.extend(scan_file(p, text))
            all_findings.extend(_multiline_scan(text, p))
            arch_results.extend(scan_architecture(p, text))
        except Exception:
            pass

    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_cat = defaultdict(int)
    ai_count = 0
    files = set()
    for f in all_findings:
        by_sev[f.severity] += 1
        by_cat[f.category] += 1
        if f.ai_specific:
            ai_count += 1
        files.add(f.file)

    arch_bad = sum(1 for a in arch_results if a["status"] == "BAD")

    return {
        "findings": [asdict(f) for f in all_findings],
        "architecture": arch_results,
        "summary": {
            "files_scanned": len(files),
            "total": len(all_findings),
            "by_severity": by_sev,
            "by_category": dict(by_cat),
            "ai_specific_issues": ai_count,
            "architecture_violations": arch_bad,
        },
    }


# ── Output formatters ────────────────────────────────────────────────────

def _fmt_summary(results: dict) -> str:
    s = results["summary"]
    sev = s["by_severity"]
    lines = [
        "=" * 56,
        "  ForgeBench Scan Results",
        "=" * 56,
        f"  Files scanned:             {s['files_scanned']}",
        f"  Total findings:             {s['total']}",
        f"    CRITICAL:                 {sev.get('CRITICAL', 0)}",
        f"    HIGH:                     {sev.get('HIGH', 0)}",
        f"    MEDIUM:                   {sev.get('MEDIUM', 0)}",
        f"    LOW:                      {sev.get('LOW', 0)}",
        f"  AI-specific issues:          {s['ai_specific_issues']}",
        f"  Architecture violations:     {s['architecture_violations']}",
        "",
        "  By category:",
    ]
    for cat, cnt in sorted(s["by_category"].items()):
        lines.append(f"    [{cat.upper():<16}] {cnt}")
    bad_arch = [a for a in results["architecture"] if a["status"] == "BAD"]
    if bad_arch:
        lines += ["", "  Architecture violations:"]
        for a in bad_arch:
            lines.append(f"    X {a['pattern']}: {a['description'][:60]}")
    return '\n'.join(lines)


def _fmt_detail(results: dict) -> str:
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sorted_f = sorted(results["findings"],
                     key=lambda f: (sev_order.get(f["severity"], 9), f["line"]))
    out = ["=" * 56, "  ForgeBench Detailed Report", "=" * 56, ""]
    for f in sorted_f:
        out += [
            f"[{f['severity']}] {f['pattern_name']}",
            f"  File: {f['file']}:{f['line']}",
            f"  Code: {f['matched_text'][:80]}",
            f"  Fix: {f['fix']}",
            "",
        ]
    return '\n'.join(out)


# ── CLI entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="ForgeBench: AI-Written Code Stress Tester")
    ap.add_argument("path", help="File or directory to scan")
    ap.add_argument("--format", choices=["summary", "detail", "json"], default="summary")
    ap.add_argument("--threshold", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="MEDIUM")
    ap.add_argument("--severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None)
    ap.add_argument("--output", help="Write output to file")
    args = ap.parse_args()

    target = Path(args.path)
    if target.is_file():
        text = target.read_text()
        results = {
            "findings": [asdict(f) for f in scan_file(target, text) + _multiline_scan(text, target)],
            "architecture": scan_architecture(target, text),
            "summary": {},
        }
    else:
        results = scan_directory(target)

    if args.severity:
        results["findings"] = [f for f in results["findings"] if f["severity"] == args.severity]

    output = json.dumps(results, indent=2) if args.format == "json" else \
             _fmt_detail(results) if args.format == "detail" else \
             _fmt_summary(results)

    if args.output:
        Path(args.output).write_text(output)
        print(f"[ForgeBench] Written to {args.output}")
    else:
        print(output)
