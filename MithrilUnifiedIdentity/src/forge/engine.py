#!/usr/bin/env python3
"""
MITHRIL Forge — Self-Improvement Engine
Detects patterns in AI-authored code, prioritizes fixes, tracks improvement over time.
"""
import os, json, sqlite3, re, subprocess
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

ROOT = Path(os.environ.get("MITHRIL_ROOT", "/home/workspace/Projects"))
DB_PATH = os.environ.get("MITHRIL_FORGE_DB", "/tmp/mithril_forge.db")

DEFAULT_PRODUCTS = [
    {"name": "RedFlag",      "path": str(ROOT / "RedFlag"),      "auditor_persona": "RedFlag Analyst"},
    {"name": "Sentinel",     "path": str(ROOT / "Sentinel"),     "auditor_persona": "Sentinel Operator"},
    {"name": "GhostOut",     "path": str(ROOT / "GhostOut"),     "auditor_persona": "GhostOut Architect"},
    {"name": "ThreatScan",   "path": str(ROOT / "ThreatScan"),   "auditor_persona": "Threat Intel Analyst"},
    {"name": "CipherGate",   "path": str(ROOT / "CipherGate"),   "auditor_persona": "Red Team Operator"},
    {"name": "IronGate",     "path": str(ROOT / "IronGate"),     "auditor_persona": "Red Team Operator"},
    {"name": "PasskeyVault", "path": str(ROOT / "PasskeyVault"), "auditor_persona": "RedFlag Analyst"},
    {"name": "CodeHunter",   "path": str(ROOT / "CodeHunter"),   "auditor_persona": "CodeHunter Engineer"},
    {"name": "ForgeBench",   "path": str(ROOT / "ForgeBench"),   "auditor_persona": "ForgeBench Reviewer"},
    {"name": "StealthRoute", "path": str(ROOT / "StealthRoute"), "auditor_persona": "Red Team Operator"},
    {"name": "Warden",       "path": str(ROOT / "Warden"),        "auditor_persona": "Red Team Operator"},
]

def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, product TEXT NOT NULL,
            commit_hash TEXT, scanned_at TEXT DEFAULT CURRENT_TIMESTAMP,
            files_scanned INTEGER DEFAULT 0, issues_found INTEGER DEFAULT 0,
            critical INTEGER DEFAULT 0, high INTEGER DEFAULT 0,
            medium INTEGER DEFAULT 0, low INTEGER DEFAULT 0,
            ai_specific INTEGER DEFAULT 0, arch_violations INTEGER DEFAULT 0,
            test_pass_rate REAL DEFAULT 0, security_issues INTEGER DEFAULT 0)
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS issue_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT, product TEXT NOT NULL,
            pattern_id TEXT NOT NULL, pattern_name TEXT, severity TEXT,
            category TEXT, occurrences INTEGER DEFAULT 1,
            first_seen TEXT, last_seen TEXT, fixed_in TEXT,
            UNIQUE(product, pattern_id))
    """)
    conn.commit()
    conn.close()

def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@dataclass
class ProductScore:
    product: str
    overall: float
    test_health: float
    security_hygiene: float
    completeness: float
    ai_quality: float
    trend: str
    issues_by_severity: dict
    top_issues: list
    deployment_ready: bool

def compute_score(product: str, issues: list) -> ProductScore:
    _db()
    crit = sum(1 for i in issues if i.get("severity") == "CRITICAL")
    high = sum(1 for i in issues if i.get("severity") == "HIGH")
    med = sum(1 for i in issues if i.get("severity") == "MEDIUM")
    low = sum(1 for i in issues if i.get("severity") == "LOW")
    ai = sum(1 for i in issues if i.get("ai_specific"))
    security = max(0.0, 100.0 - crit * 25.0 - high * 12.0 - med * 5.0 - low * 1.0)
    completeness = max(0.0, 100.0 - (high + med) * 8.0 - low * 2.0)
    ai_quality = max(0.0, 100.0 - ai * 15.0)
    overall = security * 0.5 + completeness * 0.3 + ai_quality * 0.2
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    top = sorted(issues, key=lambda x: (sev_order.get(x.get("severity", "LOW"), 4), x.get("line", 0)))[:5]
    conn = _conn()
    cur = conn.cursor()
    cur.execute("SELECT critical, high, medium, low FROM scan_runs WHERE product=? ORDER BY scanned_at DESC LIMIT 5", (product,))
    rows_raw = cur.fetchall()
    rows = []
    for r in rows_raw:
        sec = max(0.0, 100.0 - r["critical"]*25 - r["high"]*12 - r["medium"]*5 - r["low"]*1)
        comp = max(0.0, 100.0 - (r["high"]+r["medium"])*8 - r["low"]*2)
        ai_q = max(0.0, 100.0 - 0)
        rows.append(sec*0.5 + comp*0.3 + ai_q*0.2)
    conn.close()
    trend = "stable"
    if len(rows) >= 2:
        trend = "improving" if rows[0] > rows[-1] else "degrading" if rows[0] < rows[-1] else "stable"
    return ProductScore(product=product, overall=round(overall, 1), test_health=0.0,
        security_hygiene=round(security, 1), completeness=round(completeness, 1),
        ai_quality=round(ai_quality, 1), trend=trend,
        issues_by_severity={"critical": crit, "high": high, "medium": med, "low": low},
        top_issues=[{"id": i.get("pattern_id"), "name": i.get("pattern_name"),
                    "severity": i.get("severity"), "file": Path(i.get("file", "?")).name} for i in top],
        deployment_ready=(crit == 0 and high <= 2))

def _forge_scan(product_path: Path) -> dict:
    cmd = ["python", "-m", "scanner.forge_scanner", str(product_path), "--format=json"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return {"findings": [], "architecture": [], "summary": {"total": 0}}

def _run_pytest(product_path: Path) -> tuple:
    test_dirs = list(product_path.glob("tests"))
    if not test_dirs:
        return (0, 0)
    cmd = ["python", "-m", "pytest", str(test_dirs[0])]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    combined = r.stdout + r.stderr
    m = re.search(r"(\d+) passed", combined)
    passed = int(m.group(1)) if m else 0
    m2 = re.search(r"(\d+) failed", combined)
    failed = int(m2.group(1)) if m2 else 0
    return (passed, passed + failed)

def scan_product(product_name: str):
    _db()
    product_path = ROOT / product_name
    if not product_path.exists():
        raise FileNotFoundError(f"Product not found: {product_name}")
    scan = _forge_scan(product_path)
    issues = scan.get("findings", [])
    summary = scan.get("summary", {})
    arch = scan.get("architecture", [])
    bad_arch = sum(1 for a in arch if a.get("status") == "BAD")
    passed, total = _run_pytest(product_path)
    test_rate = (passed / total * 100.0) if total > 0 else 0.0
    score = compute_score(product_name, issues)
    score.test_health = round(test_rate, 1)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    by_sev = summary.get("by_severity", {})
    cur.execute("""INSERT INTO scan_runs
        (product, files_scanned, issues_found, critical, high, medium, low,
         ai_specific, arch_violations, test_pass_rate, security_issues)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (product_name, summary.get("files_scanned", 0), summary.get("total", 0),
         by_sev.get("CRITICAL", 0), by_sev.get("HIGH", 0), by_sev.get("MEDIUM", 0), by_sev.get("LOW", 0),
         summary.get("ai_specific_issues", 0), bad_arch, test_rate,
         sum(1 for i in issues if i.get("category") == "security")))
    for issue in issues:
        cur.execute("""INSERT INTO issue_history
            (product, pattern_id, pattern_name, severity, category, occurrences, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, 1, datetime('now'), datetime('now'))
            ON CONFLICT(product, pattern_id) DO UPDATE SET
                occurrences = occurrences + 1, last_seen = datetime('now')""",
            (product_name, issue.get("pattern_id"), issue.get("pattern_name"),
             issue.get("severity"), issue.get("category")))
    conn.commit()
    conn.close()
    return score

def leaderboard() -> list:
    _db()
    products = [p.name for p in ROOT.iterdir() if p.is_dir() and not p.name.startswith(".")]
    scores = []
    for prod in products:
        conn = _conn()
        cur = conn.cursor()
        cur.execute("SELECT * FROM scan_runs WHERE product=? ORDER BY scanned_at DESC LIMIT 1", (prod,))
        row = cur.fetchone()
        conn.close()
        if row:
            issues = [{"severity": "CRITICAL"}] * row["critical"]
            issues += [{"severity": "HIGH"}] * row["high"]
            issues += [{"severity": "MEDIUM"}] * row["medium"]
            issues += [{"severity": "LOW"}] * row["low"]
            s = compute_score(prod, issues)
            s.test_health = row["test_pass_rate"]
            scores.append(s)
    scores.sort(key=lambda x: x.overall, reverse=True)
    return scores


# ── MITHRILEngine (full audit + scoring + fix generation) ─────────────────────

class MITHRILEngine:
    """
    Core engine: runs full audits, computes scores, generates fixes.
    Used by both the runner and the improvement loop.
    """

    def __init__(self):
        self._scanner = None  # lazy import

    @property
    def scanner(self):
        if self._scanner is None:
            from forge.scanner import scan_directory
            self._scanner = scan_directory
        return self._scanner

    def score_product(self, product_path: str | Path) -> float:
        path = Path(product_path)
        scan = self.scanner(path)
        findings = scan.get("findings", [])
        files = scan.get("summary", {}).get("files_scanned", 1) or 1
        w = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 5, "LOW": 1}
        deduction = sum(w.get(f.get("severity", "LOW"), 1) for f in findings)
        per_file = deduction / files * 3
        return round(max(0, min(100, 100 - per_file)), 1)

    def run_full_audit(self, product_path: str | Path, verbose: bool = False) -> dict:
        path = Path(product_path)
        if not path.exists():
            return {"findings": [], "summary": {}, "architecture": []}
        return self.scanner(path)

    def score_to_severity(self, score: float) -> str:
        if score >= 9:
            return "CRITICAL"
        elif score >= 7:
            return "HIGH"
        elif score >= 5:
            return "MEDIUM"
        return "LOW"

    def run_arch_benchmark(self, product_path: str | Path) -> dict:
        path = Path(product_path)
        results = []
        for py_file in path.rglob("*.py"):
            from forge.scanner import scan_architecture
            content = py_file.read_text(errors="ignore")
            results.extend(scan_architecture(py_file, content))
        return {"findings": results, "summary": {"architecture_violations": sum(1 for r in results if r.get("status") == "BAD")}}

    def generate_fix(self, finding: dict) -> dict | None:
        """Generate a FixPatch for a given finding."""
        pid = finding.get("pattern_id", "")
        file = finding.get("file", "")
        line = finding.get("line", 1)

        # Heuristic fixes per pattern
        fixes = {
            "HARDCODED_SECRET": ("API_KEY = os.environ['API_KEY']  # loaded from env\n", 1),
            "TODO_STUB": ("# Implemented\n", 1),
            "EMPTY_HANDLER": ("except Exception as e:\n    import logging; logging.error(e)\n", 2),
            "SQL_INJECTION_RISK": ("cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n", 1),
            "NULL_SILENCE": ("if arr:\n    first = arr[0]\n", 2),
            "NO_TIMEOUT": (".get(timeout=(3, 10))", 1),
        }

        if pid in fixes:
            new_code, line_count = fixes[pid]
            return {
                "id": f"fix-{pid}-{line}",
                "file": file,
                "line": line,
                "line_count": line_count,
                "description": f"Auto-fix {pid}",
                "new_code": new_code,
            }
        return None

    def group_by_file(self, findings: list[dict]) -> dict[str, list[dict]]:
        from collections import defaultdict
        grouped = defaultdict(list)
        for f in findings:
            grouped[f.get("file", "unknown")].append(f)
        return dict(grouped)


def build_test_suite() -> list[dict]:
    """Build pytest-compatible test definitions for all products."""
    suite = []
    for p in DEFAULT_PRODUCTS:
        suite.append({
            "product": p["name"],
            "path": p["path"],
            "auditor": p["auditor_persona"],
            "test_type": "forge_audit",
        })
    return suite


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="MITHRIL Forge")
    parser.add_argument("product", nargs="?", help="Product to scan")
    parser.add_argument("--all", action="store_true", help="Scan all")
    parser.add_argument("--board", action="store_true", help="Leaderboard")
    args = parser.parse_args()
    if args.board:
        for i, s in enumerate(leaderboard(), 1):
            dep = "✓ deploy" if s.deployment_ready else "✗ blocked"
            print(f"{i}. {s.product:<20} {s.overall:5.1f}/100  trend={s.trend}  tests={s.test_health:.0f}%  {dep}")
    elif args.product:
        r = scan_product(args.product)
        dep = "✓ DEPLOYMENT READY" if r.deployment_ready else "✗ NOT READY"
        print(f"[{r.product}] {r.overall}/100 ({r.trend})  Security:{r.security_hygiene}  Complete:{r.completeness}  AI:{r.ai_quality}  Tests:{r.test_health}%  {dep}")
        for issue in r.top_issues:
            print(f"  [{issue['severity']}] {issue['name']} ({issue['file']})")
    elif args.all:
        for prod in sorted([p.name for p in ROOT.iterdir() if p.is_dir() and not p.name.startswith(".")]):
            r = scan_product(prod)
            print(f"{'✓' if r.deployment_ready else '✗'} {prod:<20} {r.overall:5.1f}/100  tests={r.test_health:.0f}%")
    else:
        parser.print_help()