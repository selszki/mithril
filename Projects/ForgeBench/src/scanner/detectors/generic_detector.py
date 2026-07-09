# ForgeBench Generic Detector — Regex fallback for all languages
"""
Regex-based anti-pattern detection for languages without a dedicated AST parser.
Used as fallback for .go, .rs, .java, .cs, .c, .cpp, .php, .rb, etc.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..analyzer.anti_patterns import (
    ANTI_PATTERNS,
    AntiPattern,
    AntiPatternFinding,
    get_pattern_by_id,
)


@dataclass
class GenericDetector:
    """Regex-based anti-pattern scanner for any text-based language."""

    def supports(self, extension: str) -> bool:
        """Generic detector supports all extensions as fallback."""
        return True  # Always available as fallback

    def scan(self, path: Path, content: str) -> list[AntiPatternFinding]:
        """Scan content using all generic-pattern anti-patterns."""
        findings: list[AntiPatternFinding] = []
        lines = content.splitlines()

        for pat in ANTI_PATTERNS:
            if pat.detector not in ("generic", "python", ""):
                continue
            if pat.multi_line:
                # Multi-line: compile pattern and search entire content
                try:
                    compiled = re.compile(pat.patterns[0], re.IGNORECASE | re.MULTILINE)
                    for match in compiled.finditer(content):
                        start = content[:match.start()].count("\n") + 1
                        line_text = lines[start - 1] if start <= len(lines) else ""
                        findings.append(self._make_finding(path, start, line_text, match.group(0), pat, lines))
                except re.error:
                    pass
            else:
                # Single-line: scan line by line
                for lineno, line in enumerate(lines, 1):
                    for regex in pat.patterns:
                        try:
                            compiled = re.compile(regex, re.IGNORECASE)
                            if compiled.search(line):
                                findings.append(self._make_finding(path, lineno, line.strip(), regex, pat, lines))
                                break  # One finding per line per pattern
                        except re.error:
                            continue

        return findings

    def _make_finding(
        self,
        path: Path,
        lineno: int,
        line: str,
        matched: str,
        pat: AntiPattern,
        lines: list[str] | None = None,
    ) -> AntiPatternFinding:
        if lines is None:
            lines = []
        ctx_s = max(0, lineno - 3)
        ctx_e = min(len(lines), lineno + 2)
        ctx = "\n".join(
            f"{'>>> ' if i == lineno - 1 else '    '}{ln}"
            for i, ln in enumerate(lines[ctx_s:ctx_e], ctx_s + 1)
        )
        return AntiPatternFinding(
            pattern_id=pat.id,
            pattern_name=pat.name,
            severity=pat.severity,
            category=pat.category,
            file=str(path),
            line=lineno,
            matched_text=matched[:120],
            context=ctx,
            ai_specific=pat.ai_specific,
            fix=pat.fix,
            references=pat.references,
            confidence=pat.confidence,
        )


def get_lines(content: str) -> list[str]:
    return content.splitlines()