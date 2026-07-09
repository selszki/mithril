#!/usr/bin/env python3
"""
ThreatScan Layer 3 — AST Structural Pattern Scan
Parses source code, extracts AST, checks for dangerous patterns.
Works on: JS, TS, Python, Bash, PowerShell, Go, PHP, Ruby, Java.
"""
import re, os, subprocess
from typing import Optional
from dataclasses import dataclass, field


# ── Dangerous Pattern Signatures ─────────────────────────────────────────────

DANGEROUS_PATTERNS = {
    # Injection
    "command_injection": {
        "python": [
            r"os\.system\s*\(",
            r"subprocess\.(run|call|Popen)\s*\(\s*[^\)]*(?:shell\s*=\s*True|cmd\s*=)",
            r"eval\s*\(",
            r"exec\s*\(",
        ],
        "javascript": [
            r"child_process\.(exec|spawn|execSync)\s*\(",
            r"eval\s*\(",
            r"new\s+Function\s*\(",
            r"require\s*\(\s*['\"]child_process['\"]",
            r"process\.binding\s*\(",
        ],
        "bash": [
            r"\|\s*bash",
            r"&\s*;\s*bash",
            r"curl.*\|",
            r"wget.*\|",
            r"\$\([^)]+\)",
            r"`[^`]+`",
        ],
        "powershell": [
            r"Invoke-Expression\s*\(",
            r"IEX\s+",
            r"Start-Process.*-Verb\s+RunAs",
            r"[System\.IO\.File]::WriteAllBytes",
            r"DownloadString.*WebClient",
        ],
        "generic": [
            r"base64\s+-d\s+<<<",
            r"python3?\s+-c\s+'",
            r"sh\s+-c\s+'",
        ],
    },
    # Obfuscation
    "obfuscated_code": {
        "generic": [
            r"(eval|exec)\s*\(\s*atob\s*\(",
            r"(eval|exec)\s*\(\s*base64_decode\s*\(",
            r"String\.fromCharCode\s*\(",
            r"\\x[0-9a-fA-F]{2}",
            r"\\u[0-9a-fA-F]{4}",
            r"concat\s*\(\s*['\"]['\"]\s*\)",
            r"join\s*\(\s*['\"]['\"]\s*\)",
        ],
    },
    # Network
    "network_exfil": {
        "generic": [
            r"curl\s+-X\s+POST",
            r"wget\s+--post-data",
            r"requests\.post\s*\(",
            r"httpx\.post\s*\(",
            r"fetch\s*\(\s*.*method\s*:\s*['\"]POST['\"]",
            r"http\.request\s*\(",
            r"Net\.HTTP\.(post|get)\s*\(",
        ],
    },
    # Persistence
    "persistence": {
        "bash": [
            r"crontab\s+-",
            r"echo\s+['\"].*\*.*\*.*\*",
            r"ln\s+-sf\s+.*systemd",
            r"update-rc\.d",
        ],
        "javascript": [
            r"\.ssh\/authorized_keys",
            r"launchd\.plist",
            r"cron",
            r"forever\.js",
        ],
        "generic": [
            r"HKEY_LOCAL_MACHINE\\.*Run",
            r"HKLM\\.*\\Run",
            r"reg\s+add\s+.*\/v\s+.*\/t\s+REG_SZ",
        ],
    },
    # Dangerous file operations
    "file_exfil": {
        "generic": [
            r"chmod\s+[47]\d{3}",
            r"chmod\s+\+x",
            r"mknod\s+",
            r"cat\s+/etc\/passwd",
            r"grep\s+-r\s+--include=.*password",
            r"find\s+.*-name\s+.*id_rsa",
        ],
    },
}


# ── Language Detection ────────────────────────────────────────────────────────

def detect_language(file_path: str) -> Optional[str]:
    ext_map = {
        ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
        ".ts": "typescript", ".tsx": "typescript", ".jsx": "typescript",
        ".py": "python", ".pyw": "python",
        ".sh": "bash", ".bash": "bash", ".zsh": "bash",
        ".ps1": "powershell", ".psm1": "powershell",
        ".go": "go", ".rs": "rust",
        ".php": "php", ".rb": "ruby",
        ".java": "java", ".c": "c", ".cpp": "csharp", ".cs": "csharp",
        ".js.html": "javascript", ".php.html": "php",
    }
    ext = os.path.splitext(file_path)[-1].lower()
    # More specific detection via shebang
    try:
        with open(file_path, "rb") as f:
            first = f.read(256).decode("utf-8", errors="ignore")
        if first.startswith("#!"):
            if "python" in first: return "python"
            if "bash" in first or "sh" in first: return "bash"
            if "node" in first: return "javascript"
            if "powershell" in first.lower(): return "powershell"
    except Exception:
        pass
    return ext_map.get(f".{ext}", ext_map.get(os.path.splitext(file_path)[1]) or "generic")


# ── Pattern Matching ─────────────────────────────────────────────────────────

def scan_content(content: str, language: str) -> list[dict]:
    findings = []
    all_patterns = DANGEROUS_PATTERNS.get("generic", []) + DANGEROUS_PATTERNS.get(language, [])

    for category, patterns in DANGEROUS_PATTERNS.items():
        category_patterns = patterns.get("generic", []) + patterns.get(language, [])
        for pattern in category_patterns:
            try:
                matches = re.finditer(pattern, content, re.MULTILINE | re.IGNORECASE)
                for m in matches:
                    line_num = content[:m.start()].count("\n") + 1
                    line_start = content.rfind("\n", 0, m.start()) + 1
                    line_end = content.find("\n", m.end())
                    snippet = content[line_start:line_end].strip()
                    findings.append({
                        "type": f"{category}_pattern",
                        "pattern": pattern[:80],
                        "category": category,
                        "line": line_num,
                        "snippet": snippet[:120],
                        "confidence": 0.85 if category in ("injection", "obfuscation") else 0.7,
                    })
            except re.error:
                pass

    return findings


# ── AST Parsing (basic structural analysis) ───────────────────────────────────

LANGUAGE_PARSERS = {
    "python": ["python3", "-c", """
import ast, sys
try:
    with open(sys.argv[1]) as f:
        src = f.read()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if hasattr(node.func, 'id') and node.func.id in ('eval', 'exec', 'compile'):
                print(f'CALL:{node.lineno}:{node.func.id}')
            if hasattr(node.func, 'attr') and node.func.attr in ('system', 'popen'):
                print(f'CALL:{node.lineno}:{node.func.attr}')
        if isinstance(node, ast.Import):
            print(f'IMPORT:{node.lineno}:{",".join(a.name for a in node.names)}')
        if isinstance(node, ast.ImportFrom):
            print(f'IMPORTFROM:{node.lineno}:{node.module}:{",".join(a.name for a in node.names)}')
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if hasattr(t, 'id'):
                    print(f'ASSIGN:{node.lineno}:{t.id}')
except: pass
"""],
    "javascript": ["node", "-e", """
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8');
// Check for dangerous patterns via regex (lightweight AST substitute)
const dangerous = [/child_process|require\\s*\\(['"]child_process|eval\\s*\\(|new Function|process\\.binding|__dirname|__filename/gi];
dangerous.forEach(r => { let m; while((m=r.exec(src)) !== null) {
  let line = src.substring(0,m.index).split('\\n').length;
  console.log('DANGER:'+line+':'+m[0]);
}});
"""],
}


def parse_ast(file_path: str, language: str) -> list[dict]:
    """Lightweight AST-based analysis for supported languages."""
    if language not in LANGUAGE_PARSERS:
        return scan_content(open(file_path).read() if os.path.getsize(file_path) < 1_000_000 else "", language)

    parser_cmd = LANGUAGE_PARSERS[language]
    try:
        result = subprocess.run(parser_cmd + [file_path], capture_output=True, text=True, timeout=10)
        findings = []
        for line in result.stdout.splitlines():
            if line.startswith("CALL:") or line.startswith("DANGER:"):
                parts = line.split(":", 2)
                findings.append({
                    "type": "ast_call",
                    "call": parts[2] if len(parts) > 2 else parts[1],
                    "line": int(parts[1]),
                    "category": "dangerous_api",
                    "confidence": 0.9,
                    "snippet": f"call: {parts[2] if len(parts) > 2 else parts[1]}",
                })
        return findings
    except Exception:
        return []


# ── Main ──────────────────────────────────────────────────────────────────────

def scan_file(file_path: str) -> dict:
    if not os.path.exists(file_path):
        return {"error": "file not found", "layer": "ast", "passed": False}

    try:
        size = os.path.getsize(file_path)
        if size > 5_000_000:
            return {"error": "file too large (>5MB)", "layer": "ast", "passed": True}
    except Exception:
        return {"error": str(e), "layer": "ast", "passed": True}

    language = detect_language(file_path)

    # For small files, read and scan content
    try:
        with open(file_path, "rb") as f:
            content = f.read(500_000).decode("utf-8", errors="ignore")
    except Exception:
        return {"error": "could not read file", "layer": "ast", "passed": True}

    findings = scan_content(content, language)
    ast_findings = parse_ast(file_path, language)
    all_findings = findings + ast_findings

    # Score calculation
    high_conf = [f for f in all_findings if f.get("confidence", 0) >= 0.9 and f.get("category") == "injection"]
    med_conf = [f for f in all_findings if f.get("confidence", 0) >= 0.7]

    score = min(100, len(all_findings) * 10 + len(high_conf) * 20)
    verdict = "dangerous" if len(high_conf) >= 2 or score >= 60 else "suspicious" if all_findings else "clean"

    indicators = [f"{f['type']} @ line {f.get('line', '?')}" for f in all_findings[:15]]

    return {
        "layer": "ast",
        "passed": verdict == "clean",
        "score": score,
        "verdict": verdict,
        "details": f"AST scan ({language}): {len(all_findings)} pattern(s) found — {verdict}",
        "indicators": indicators,
        "language": language,
        "findings": all_findings[:20],
    }


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else __file__
    r = scan_file(path)
    print(f"Language: {r.get('language', 'unknown')}")
    print(f"Result: {r.get('verdict', 'unknown')} (score={r.get('score', 0)})")
    print(f"Details: {r.get('details', '')}")
    if r.get("indicators"):
        for ind in r["indicators"][:5]:
            print(f"  → {ind}")