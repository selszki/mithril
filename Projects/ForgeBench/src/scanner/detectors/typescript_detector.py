# ForgeBench TypeScript Detector
"""
Analyzes TypeScript/TSX files for anti-patterns.
Handles TypeScript-specific syntax (interfaces, types, generics, decorators).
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


_TYPESCRIPT_PATTERNS: list[AntiPattern] = [p for p in ANTI_PATTERNS if p.id in {
    "HARDCODED_SECRET", "SQL_INJECTION_RISK", "PATH_TRAVERSAL", "WEAK_CRYPTO",
    "N_PLUS_1", "NO_STREAM_BATCH", "NO_TIMEOUT", "OVER_ENGINEERING", "GOD_OBJECT",
    "MAGIC_NUMBER", "MEANINGLESS_NAME", "TYPE_ANY_CAST", "UNNECESSARY_IF_TRUE",
    "INCONSISTENT_PATTERNS", "EMPTY_HANDLER", "COPY_PASTE_CODE", "COPY_PASTE_REUSE",
    "COMMAND_INJECTION",
}]


class TypeScriptDetector:
    """TypeScript/TSX anti-pattern scanner."""

    def supports(self, extension: str) -> bool:
        return extension in {".ts", ".tsx"}

    def scan(self, path: Path, content: str) -> list[AntiPatternFinding]:
        findings = []
        lines = content.splitlines()

        for pat in _TYPESCRIPT_PATTERNS:
            for lineno, line in enumerate(lines, 1):
                stripped = line.strip()
                # Skip comments
                if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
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

        findings.extend(self._check_ts_specific(path, content, lines))
        return findings

    def _check_ts_specific(self, path: Path, content: str, lines: list[str]) -> list[AntiPatternFinding]:
        findings = []

        # TYPE_ANY_CAST: as any, as unknown, // @ts-ignore, // @ts-expect-error, // @ts-nocheck
        for lineno, line in enumerate(lines, 1):
            if re.search(r"\bas\s+(?:any|unknown)\b", line) or re.search(r"@ts-(?:ignore|expect-error|nocheck)", line):
                pat = get_pattern_by_id("TYPE_ANY_CAST")
                if pat:
                    ctx_s = max(0, lineno - 2)
                    ctx_e = min(len(lines), lineno + 2)
                    context = "\n".join(
                        f"{'>>> ' if i == lineno - 1 else '    '}{ln}"
                        for i, ln in enumerate(lines[ctx_s:ctx_e], ctx_s + 1)
                    )
                    findings.append(AntiPatternFinding(
                        pattern_id=pat.id, pattern_name=pat.name, severity=pat.severity,
                        category=pat.category, file=str(path), line=lineno,
                        matched_text=line.strip()[:120], context=context,
                        ai_specific=pat.ai_specific, fix=pat.fix,
                        references=pat.references, confidence=pat.confidence,
                    ))

        # OVER_ENGINEERING: I-prefixed interfaces (IUserService, IDataProvider)
        for lineno, line in enumerate(lines, 1):
            if re.match(r"\s*(?:interface|type)\s+[AI-Z]\w+", line):
                pat = get_pattern_by_id("OVER_ENGINEERING")
                if pat:
                    findings.append(AntiPatternFinding(
                        pattern_id=pat.id, pattern_name=pat.name, severity=pat.severity,
                        category=pat.category, file=str(path), line=lineno,
                        matched_text=line.strip()[:120], context="", ai_specific=pat.ai_specific,
                        fix=pat.fix, references=pat.references, confidence=pat.confidence,
                    ))

        # NO_TIMEOUT: axios.get/post without timeout, fetch without timeout
        for lineno, line in enumerate(lines, 1):
            if (re.search(r"\baxios\.(?:get|post|put|patch|delete)\s*\(", line) or re.search(r"\bfetch\s*\(", line)) and "timeout" not in line:
                pat = get_pattern_by_id("NO_TIMEOUT")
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
            if s.startswith("//") or s.startswith("/*"):
                continue
            m = re.match(r"(?:function|const|class|interface|type|async\s+function)\s+(\w+)", s)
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