# ForgeBench JavaScript Detector — Regex + basic AST analysis
"""
Analyzes JavaScript/JSX files for anti-patterns.
Uses regex patterns for speed, with basic structural awareness.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..analyzer.anti_patterns import AntiPatternFinding

from ..analyzer.anti_patterns import (
    AntiPattern,
    AntiPatternFinding,
    ANTI_PATTERNS,
    get_pattern_by_id,
)


_JAVASCRIPT_PATTERNS: list[AntiPattern] = [p for p in ANTI_PATTERNS if p.id in {
    "HARDCODED_SECRET", "SQL_INJECTION_RISK", "PATH_TRAVERSAL", "WEAK_CRYPTO",
    "N_PLUS_1", "NO_STREAM_BATCH", "NO_TIMEOUT", "OVER_ENGINEERING", "GOD_OBJECT",
    "MAGIC_NUMBER", "MEANINGLESS_NAME", "TYPE_ANY_CAST", "UNNECESSARY_IF_TRUE",
    "INCONSISTENT_PATTERNS", "EMPTY_HANDLER", "COPY_PASTE_CODE", "UNNECESSARY_IF_TRUE",
    "COMMAND_INJECTION", "COPY_PASTE_REUSE",
}]


class JavaScriptDetector:
    """JavaScript/JSX anti-pattern scanner."""

    def supports(self, extension: str) -> bool:
        return extension in {".js", ".mjs", ".jsx"}

    def scan(self, path: Path, content: str) -> list[AntiPatternFinding]:
        findings = []
        lines = content.splitlines()

        for pat in _JAVASCRIPT_PATTERNS:
            for lineno, line in enumerate(lines, 1):
                stripped = line.strip()
                if stripped.startswith("//") or stripped.startswith("/*"):
                    continue

                for regex in pat.patterns:
                    try:
                        if re.search(regex, line, re.IGNORECASE):
                            ctx_s = max(0, lineno - 3)
                            ctx_e = min(len(lines), lineno + 2)
                            context = "\n".join(
                                f"{'>>> ' if i == lineno - 1 else '    '}{ln}"
                                for i, ln in enumerate(lines[ctx_s:ctx_e], ctx_s + 1)
                            )
                            findings.append(AntiPatternFinding(
                                pattern_id=pat.id,
                                pattern_name=pat.name,
                                severity=pat.severity,
                                category=pat.category,
                                file=str(path),
                                line=lineno,
                                matched_text=line.strip()[:120],
                                context=context,
                                ai_specific=pat.ai_specific,
                                fix=pat.fix,
                                references=pat.references,
                                confidence=pat.confidence,
                            ))
                    except re.error:
                        pass

        # Additional JS-specific checks
        findings.extend(self._check_js_specific(path, content, lines))

        return findings

    def _check_js_specific(self, path: Path, content: str, lines: list[str]) -> list[AntiPatternFinding]:
        findings = []

        # NO_TIMEOUT: fetch() without timeout
        for lineno, line in enumerate(lines, 1):
            if re.search(r"\bfetch\s*\([^)]*\)", line) and "timeout" not in line.lower():
                pat = get_pattern_by_id("NO_TIMEOUT")
                if pat and not any("timeout" in l.lower() for l in lines[max(0, lineno-2):lineno+1]):
                    findings.append(AntiPatternFinding(
                        pattern_id=pat.id, pattern_name=pat.name, severity=pat.severity,
                        category=pat.category, file=str(path), line=lineno,
                        matched_text=line.strip()[:120], context="", ai_specific=pat.ai_specific,
                        fix=pat.fix, references=pat.references, confidence=pat.confidence,
                    ))

        # TYPE_ANY_CAST: as any, // @ts-ignore, // @ts-expect-error
        for lineno, line in enumerate(lines, 1):
            if re.search(r"\bas\s+any\b", line) or re.search(r"@ts-ignore", line):
                pat = get_pattern_by_id("TYPE_ANY_CAST")
                if pat:
                    findings.append(AntiPatternFinding(
                        pattern_id=pat.id, pattern_name=pat.name, severity=pat.severity,
                        category=pat.category, file=str(path), line=lineno,
                        matched_text=line.strip()[:120], context="", ai_specific=pat.ai_specific,
                        fix=pat.fix, references=pat.references, confidence=pat.confidence,
                    ))

        # UNNECESSARY_IF_TRUE: if (true) / if (false)
        for lineno, line in enumerate(lines, 1):
            if re.search(r"\bif\s*\(\s*(?:true|false|1\s*==\s*1)\s*\)", line, re.IGNORECASE):
                pat = get_pattern_by_id("UNNECESSARY_IF_TRUE")
                if pat:
                    findings.append(AntiPatternFinding(
                        pattern_id=pat.id, pattern_name=pat.name, severity=pat.severity,
                        category=pat.category, file=str(path), line=lineno,
                        matched_text=line.strip()[:120], context="", ai_specific=pat.ai_specific,
                        fix=pat.fix, references=pat.references, confidence=pat.confidence,
                    ))

        # COPY_PASTE_REUSE: duplicate function/class names
        top_defs = []
        for lineno, line in enumerate(lines, 1):
            s = line.strip()
            if s.startswith("//"):
                continue
            m = re.match(r"(?:function|const|class|async\s+function)\s+(\w+)", s)
            if m:
                top_defs.append((lineno, m.group(1), s))
        by_name: dict[str, list[tuple[int, str, str]]] = {}
        for lineno, name, text in top_defs:
            by_name.setdefault(name, []).append((lineno, name, text))
        for name, occs in by_name.items():
            if len(occs) >= 2:
                lineno, _, _ = occs[0]
                pat = get_pattern_by_id("COPY_PASTE_REUSE")
                if pat:
                    findings.append(AntiPatternFinding(
                        pattern_id=pat.id, pattern_name=pat.name, severity=pat.severity,
                        category=pat.category, file=str(path), line=lineno,
                        matched_text=f"Duplicate '{name}' defined {len(occs)}x",
                        context="\n".join(f"   line {ln}: {t}" for ln, _, t in occs),
                        ai_specific=pat.ai_specific, fix=pat.fix,
                        references=pat.references, confidence=pat.confidence,
                    ))

        return findings