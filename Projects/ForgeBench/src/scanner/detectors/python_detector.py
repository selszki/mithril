# ForgeBench Python Detector — AST-based anti-pattern detection
"""
Uses Python's AST module to perform deep structural analysis of Python source code.
Catches patterns that regex-based scanning would miss or misidentify.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..analyzer.anti_patterns import (
    ANTI_PATTERNS,
    AntiPattern,
    AntiPatternFinding,
    get_pattern_by_id,
    PATTERN_MAP,
)


@dataclass
class PythonDetector:
    """AST-based Python code analyzer."""

    def supports(self, extension: str) -> bool:
        return extension == ".py"

    def scan(self, path: Path, content: str) -> list[AntiPatternFinding]:
        """Run full AST analysis on Python source."""
        try:
            tree = ast.parse(content, filename=str(path))
        except SyntaxError:
            return self._fallback_scan(path, content)

        visitor = PyFindingVisitor(path, content)
        visitor.visit(tree)
        return visitor.findings

    def _fallback_scan(self, path: Path, content: str) -> list[AntiPatternFinding]:
        """Line-based fallback for files that can't be parsed as valid Python."""
        findings = []
        lines = content.splitlines()
        for lineno, line in enumerate(lines, 1):
            for pat in ANTI_PATTERNS:
                for regex in pat.patterns:
                    try:
                        if re.search(regex, line, re.IGNORECASE):
                            findings.append(_make_finding(path, content, lineno, line.strip(), pat))
                            break
                    except re.error:
                        continue
        return findings


def _make_finding(
    path: Path,
    content: str,
    lineno: int,
    matched_text: str,
    pat: AntiPattern,
) -> AntiPatternFinding:
    lines = content.splitlines()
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
        matched_text=matched_text[:120],
        context=ctx,
        ai_specific=pat.ai_specific,
        fix=pat.fix,
        references=pat.references,
        confidence=pat.confidence,
    )


class PyFindingVisitor(ast.NodeVisitor):
    """AST visitor that collects anti-pattern findings."""

    def __init__(self, path: Path, content: str):
        self.path = path
        self.content = content
        self.findings: list[AntiPatternFinding] = []
        self._lines = content.splitlines()

    def _ctx(self, lineno: int) -> str:
        ctx_s = max(0, lineno - 3)
        ctx_e = min(len(self._lines), lineno + 2)
        return "\n".join(
            f"{'>>> ' if i == lineno - 1 else '    '}{ln}"
            for i, ln in enumerate(self._lines[ctx_s:ctx_e], ctx_s + 1)
        )

    def _append(self, pat: AntiPattern, lineno: int, matched: str) -> None:
        self.findings.append(_make_finding(self.path, self.content, lineno, matched, pat))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # TODO_STUB: bare pass body
        if self._is_stub_body(node.body):
            pat = get_pattern_by_id("TODO_STUB")
            if pat:
                self._append(pat, node.lineno, f"def {node.name}(...): pass")
        # GOD_OBJECT: long parameter list
        if len(node.args.args) > 17:
            pat = get_pattern_by_id("GOD_OBJECT")
            if pat:
                self._append(pat, node.lineno, f"def {node.name}(...): ...")
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if len(node.name) >= 50:
            pat = get_pattern_by_id("GOD_OBJECT")
            if pat:
                self._append(pat, node.lineno, f"class {node.name[:50]}...:")
        if re.match(r"^\w*[Ii]nterface\w*$", node.name) or re.match(r"^\w*Factory\w*$", node.name):
            pat = get_pattern_by_id("OVER_ENGINEERING")
            if pat:
                self._append(pat, node.lineno, f"class {node.name}:")
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        for handler in node.handlers:
            if handler.body and isinstance(handler.body[-1], ast.Pass):
                pat = get_pattern_by_id("EMPTY_HANDLER")
                if pat:
                    self._append(pat, handler.lineno, "except: pass")
            if not handler.type:
                pat = get_pattern_by_id("EMPTY_HANDLER")
                if pat:
                    self._append(pat, handler.lineno, "except: ...")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                name = target.id
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    val = node.value.value
                    if _looks_like_secret(name, val):
                        pat = get_pattern_by_id("HARDCODED_SECRET")
                        if pat:
                            self._append(pat, node.lineno, f'{name} = "..."')
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if isinstance(node.target, ast.Name):
                name = node.target.id
                val = node.value.value
                if _looks_like_secret(name, val):
                    pat = get_pattern_by_id("HARDCODED_SECRET")
                    if pat:
                        self._append(pat, node.lineno, f"{name}: str = \"...\"")

    def visit_For(self, node: ast.For) -> None:
        body_source = ""
        for child in node.body:
            body_source += ast.unparse(child) + "\n"
        n1_patterns = [r"find_one\s*\(", r"find\s*\(", r"query\s*\(", r"execute\s*\("]
        if any(re.search(p, body_source) for p in n1_patterns):
            pat = get_pattern_by_id("N_PLUS_1")
            if pat:
                self._append(pat, node.lineno, f"for ... in ...: ...")
        for child in ast.walk(node):
            if isinstance(child, ast.AugAssign):
                if isinstance(child.op, ast.Add):
                    if isinstance(child.value, (ast.Constant, ast.FormattedValue)):
                        pat = get_pattern_by_id("STRING_CONCAT_LOOP")
                        if pat:
                            self._append(pat, child.lineno, f"{ast.unparse(child.target)} += ...")
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                call_str = ast.unparse(item.context_expr.func)
                if "NamedTemporaryFile" in call_str:
                    for kw in item.context_expr.keywords:
                        if kw.arg == "delete" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                            pat = get_pattern_by_id("INSECURE_TEMP")
                            if pat:
                                self._append(pat, node.lineno, ast.unparse(item.context_expr))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_str = ast.unparse(node.func)
        if re.match(r"^requests\.(get|post|put|patch|delete)\s*\(", call_str):
            has_timeout = any(isinstance(kw.value, ast.Constant) for kw in node.keywords if kw.arg == "timeout")
            if not has_timeout:
                pat = get_pattern_by_id("NO_TIMEOUT")
                if pat:
                    self._append(pat, node.lineno, call_str[:80])
        if "execute" in call_str or "cursor" in call_str:
            if node.args:
                arg_str = ast.unparse(node.args[0])
                if ("f\"" in arg_str or "f'" in arg_str or "%" in arg_str) and any(kw in arg_str.lower() for kw in ["select", "insert", "update", "delete"]):
                    pat = get_pattern_by_id("SQL_INJECTION_RISK")
                    if pat:
                        self._append(pat, node.lineno, arg_str[:80])
        weak_crypto = ["md5", "sha1", "DES.new", "Blowfish.new", "RC4.new"]
        if any(w in call_str for w in weak_crypto):
            pat = get_pattern_by_id("WEAK_CRYPTO")
            if pat:
                self._append(pat, node.lineno, call_str[:80])
        dangerous = ["os.system", "os.popen", "eval", "exec"]
        if any(d in call_str for d in dangerous):
            pat = get_pattern_by_id("COMMAND_INJECTION")
            if pat:
                self._append(pat, node.lineno, call_str[:80])
        if "NamedTemporaryFile" in call_str:
            has_delete_false = any(isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords if kw.arg == "delete")
            if has_delete_false:
                pat = get_pattern_by_id("INSECURE_TEMP")
                if pat:
                    self._append(pat, node.lineno, ast.unparse(node))
        self.generic_visit(node)

    def _is_stub_body(self, body: list) -> bool:
        if not body:
            return False
        if len(body) == 1:
            node = body[0]
            if isinstance(node, ast.Pass):
                return True
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Ellipsis):
                return True
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Name) and node.exc.id == "NotImplementedError":
                return True
        return False


def _looks_like_secret(name: str, value: str) -> bool:
    if not isinstance(value, str) or len(value) < 8:
        return False
    secret_patterns = ["api_key", "apiKey", "secret", "password", "passwd", "pwd", "token", "bearer", "auth"]
    name_lower = name.lower()
    for pat in secret_patterns:
        if pat in name_lower:
            return True
    key_patterns = [
        r"sk[-_][a-zA-Z0-9]{16,}",
        r"pk_live_[a-zA-Z0-9]{16,}",
        r"sk_test_[a-zA-Z0-9]{16,}",
        r"rk_live_[a-zA-Z0-9]{16,}",
        r"eyJ[a-zA-Z0-9_-]{10,}\.",
        r"AIza[a-zA-Z0-9_-]{20,}",
        r"xox[baprs]-[a-zA-Z0-9-]{20,}",
        r"ghp_[a-zA-Z0-9]{20,}",
    ]
    for p in key_patterns:
        if re.match(p, value):
            return True
    return False