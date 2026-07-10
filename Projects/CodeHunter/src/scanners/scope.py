"""
Scope Parser + Enforcer
Parses bug bounty program scope text into structured in/out patterns
and filters findings against out-of-scope patterns.
"""
import re
from typing import Optional

from pydantic import BaseModel

class ScopeConfig(BaseModel):
    in_scope: list[str] = []
    out_scope: list[str] = []

def parse_scope(text: str) -> ScopeConfig:
    """
    Parse program scope text into structured in/out patterns.
    Supports formats:
      *.example.com          → in-scope domain
      !*.internal           → out-of-scope pattern
      /api/v1/*              → in-scope path
      !src/internal/         → out-of-scope path
    """
    in_scope, out_scope = [], []
    for line in text.strip().splitlines():
        line = line.strip()
        if not line or line.startswith('#') or line.startswith('//'):
            continue
        is_neg = line.startswith('!')
        raw = line.lstrip('!').strip()
        # Normalise glob to regex
        pattern = _glob_to_regex(raw)
        target = out_scope if is_neg else in_scope
        target.append(pattern)
    return ScopeConfig(in_scope=in_scope, out_scope=out_scope)

def _glob_to_regex(pattern: str) -> str:
    """Convert rough glob to anchored regex.

    Treats `.` as a literal dot, `*` as `.*`. Any pre-existing backslash
    escapes in the user input (e.g. `\\.`) are preserved.
    """
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out.append(pattern[i:i+2])
            i += 2
            continue
        if c == ".":
            out.append(r"\.")
        elif c == "*":
            out.append(".*")
        elif c in r"^$+?{}[]|()":
            out.append("\\" + c)
        else:
            out.append(c)
        i += 1
    compiled = "".join(out)
    if compiled.endswith("/"):
        compiled += ".*"
    return f"^{compiled}$"

def enforce_scope(findings, scope):
    """Remove findings whose file_path matches any out-of-scope pattern.
    Accepts both Finding objects and plain dicts for backwards compatibility.
    """
    if not scope or not scope.out_scope:
        return list(findings)
    filtered = []
    for f in findings:
        if isinstance(f, dict):
            path = f.get('file_path') or ''
            if any(re.search(pat, path) for pat in scope.out_scope):
                f['_suppressed_reason'] = 'out_of_scope'
                continue
            filtered.append(f)
        else:
            path = getattr(f, 'file_path', '') or ''
            if any(re.search(pat, path) for pat in scope.out_scope):
                continue
            filtered.append(f)
    return filtered

def scope_from_text(text: str) -> ScopeConfig:
    """Alias for parse_scope — for use in pipeline."""
    return parse_scope(text)
