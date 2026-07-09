#!/usr/bin/env python3
"""
Threat Tracker — Real-time CVE intelligence aggregator
Collects, correlates, and surfaces threat intelligence across all sources.
"""

import os, json, time, sqlite3
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from dataclasses import dataclass, asdict
from typing import Optional

@dataclass
class ThreatStats:
    cve_id: str
    title: str
    severity: str
    cvss_score: float
    epss_score: float
    epss_percentile: float
    is_exploited: bool
    cwe_id: str
    source: str
    published: str
    last_seen: str
    language: Optional[str] = None
    tag: Optional[str] = None
    researcher_count: int = 0

@dataclass
class DashboardMetrics:
    total_tracked: int
    critical_active: int
    exploited_count: int
    top_cwe: list[tuple[str, int]]
    recent_30d: list[ThreatStats]
    by_source: dict[str, int]
    by_language: dict[str, int]
    risk_distribution: dict[str, int]

class ThreatTracker:
    """Aggregates CVE intelligence from all sources for real-time dashboard."""

    DB_PATH = os.getenv("THREAT_DB", "/tmp/codehunter_threats.db")

    def __init__(self):
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.DB_PATH)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tracked_cves (
                cve_id TEXT PRIMARY KEY,
                title TEXT,
                severity TEXT,
                cvss_score REAL,
                epss_score REAL,
                epss_percentile REAL,
                is_exploited INTEGER,
                cwe_id TEXT,
                source TEXT,
                published TEXT,
                last_seen TEXT,
                language TEXT,
                tag TEXT,
                researcher_count INTEGER DEFAULT 0,
                raw_json TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS researcher_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                cve_id TEXT,
                action TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cve_severity ON tracked_cves(severity)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cve_epss ON tracked_cves(epss_score DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cve_exploited ON tracked_cves(is_exploited)")
        conn.commit()

    def track_cves(self, cves: list[dict]):
        """Bulk ingest CVE records from n8n / direct API."""
        conn = sqlite3.connect(self.DB_PATH)
        now = datetime.now(timezone.utc).isoformat()
        for cve in cves:
            conn.execute("""
                INSERT INTO tracked_cves
                  (cve_id,title,severity,cvss_score,epss_score,epss_percentile,
                   is_exploited,cwe_id,source,published,last_seen,language,tag,raw_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(cve_id) DO UPDATE SET
                  title=excluded.title, severity=excluded.severity,
                  cvss_score=excluded.cvss_score, epss_score=excluded.epss_score,
                  epss_percentile=excluded.epss_percentile, is_exploited=excluded.is_exploited,
                  cwe_id=excluded.cwe_id, last_seen=excluded.last_seen,
                  researcher_count=researcher_count+1
            """, (
                cve.get("cve_id"), cve.get("title"), cve.get("severity"),
                cve.get("cvss_score", 0), cve.get("epss_score", 0), cve.get("epss_percentile", 0),
                1 if cve.get("is_exploited") else 0, cve.get("cwe_id"),
                cve.get("source", "unknown"), cve.get("published", ""),
                now, cve.get("language"), cve.get("tag"),
                json.dumps(cve),
            ))
        conn.commit()

    def record_activity(self, user_id: str, cve_id: str, action: str):
        conn = sqlite3.connect(self.DB_PATH)
        conn.execute(
            "INSERT INTO researcher_activity (user_id,cve_id,action) VALUES (?,?,?)",
            (user_id, cve_id, action)
        )
        conn.commit()

    def get_dashboard(self) -> DashboardMetrics:
        conn = sqlite3.connect(self.DB_PATH)
        conn.row_factory = sqlite3.Row

        total = conn.execute("SELECT COUNT(*) FROM tracked_cves").fetchone()[0]
        crit = conn.execute(
            "SELECT COUNT(*) FROM tracked_cves WHERE severity IN ('CRITICAL','HIGH')"
        ).fetchone()[0]
        exploited = conn.execute(
            "SELECT COUNT(*) FROM tracked_cves WHERE is_exploited=1"
        ).fetchone()[0]
        top_cwe = conn.execute("""
            SELECT cwe_id, COUNT(*) cnt FROM tracked_cves
            WHERE cwe_id IS NOT NULL AND cwe_id != ''
            GROUP BY cwe_id ORDER BY cnt DESC LIMIT 8
        """).fetchall()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        recent = conn.execute("""
            SELECT * FROM tracked_cves WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT 50
        """, (cutoff,)).fetchall()
        by_src = conn.execute(
            "SELECT source, COUNT(*) FROM tracked_cves GROUP BY source"
        ).fetchall()
        by_lang = conn.execute("""
            SELECT language, COUNT(*) FROM tracked_cves
            WHERE language IS NOT NULL GROUP BY language ORDER BY COUNT(*) DESC
        """).fetchall()
        risk = {
            "CRITICAL+exploited": conn.execute(
                "SELECT COUNT(*) FROM tracked_cves WHERE severity='CRITICAL' AND is_exploited=1"
            ).fetchone()[0],
            "CRITICAL": conn.execute(
                "SELECT COUNT(*) FROM tracked_cves WHERE severity='CRITICAL' AND is_exploited=0"
            ).fetchone()[0],
            "HIGH": conn.execute(
                "SELECT COUNT(*) FROM tracked_cves WHERE severity='HIGH'"
            ).fetchone()[0],
            "MEDIUM": conn.execute(
                "SELECT COUNT(*) FROM tracked_cves WHERE severity='MEDIUM'"
            ).fetchone()[0],
            "LOW/INFO": conn.execute(
                "SELECT COUNT(*) FROM tracked_cves WHERE severity IN ('LOW','INFO')"
            ).fetchone()[0],
        }

        return DashboardMetrics(
            total_tracked=total, critical_active=crit, exploited_count=exploited,
            top_cwe=[(r["cwe_id"], r["cnt"]) for r in top_cwe],
            recent_30d=[ThreatStats(**dict(r)) for r in recent],
            by_source={r["source"]: r["COUNT(*)"] for r in by_src},
            by_language={r["language"]: r["COUNT(*)"] for r in by_lang},
            risk_distribution=risk,
        )

    def get_cve_detail(self, cve_id: str) -> Optional[dict]:
        conn = sqlite3.connect(self.DB_PATH)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM tracked_cves WHERE cve_id=?", (cve_id,)
        ).fetchone()
        return dict(row) if row else None

def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--cve-list", help="JSON file of CVEs to ingest")
    p.add_argument("--dashboard", action="store_true")
    p.add_argument("--cve", help="Detail on specific CVE")
    args = p.parse_args()
    t = ThreatTracker()
    if args.cve_list:
        cves = json.load(open(args.cve_list))
        t.track_cves(cves)
        print(f"[+] Tracked {len(cves)} CVEs")
    if args.dashboard:
        d = t.get_dashboard()
        print(f"\n  CODEHUNTER THREAT DASHBOARD")
        print(f"  Total tracked: {d.total_tracked}  |  Critical/High: {d.critical_active}  |  KEV confirmed: {d.exploited_count}")
        print(f"  Top CWE patterns:")
        for cwe, cnt in d.top_cwe[:6]:
            print(f"    {cwe}: {cnt}")
        print(f"  Risk dist: {d.risk_distribution}")
    if args.cve:
        print(json.dumps(t.get_cve_detail(args.cve), indent=2))

if __name__ == "__main__":
    main()
