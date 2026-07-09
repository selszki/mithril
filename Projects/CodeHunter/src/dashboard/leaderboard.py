#!/usr/bin/env python3
"""
Researcher Leaderboard + Analytics
Tracks contributions, rankings, and impact metrics for the community.
"""

import sqlite3, json
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from dataclasses import dataclass

@dataclass
class ResearcherProfile:
    user_id: str
    total_findings: int
    verified_findings: int
    avg_confidence: float
    top_cwes: list[tuple[str, int]]
    reputation_score: float
    tier: str
    joined_at: str
    last_active: str

@dataclass
class LeaderboardEntry:
    rank: int
    user_id: str
    score: float
    verified_count: int
    total_findings: int
    top_cwe: str
    tier: str

class ResearcherLeaderboard:
    """Tracks researcher impact and maintains community rankings."""

    DB_PATH = "/tmp/codehunter_researcher_stats.db"

    def __init__(self, db_path=None):
        if db_path:
            self.DB_PATH = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.DB_PATH)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS researcher_stats (
                user_id TEXT PRIMARY KEY,
                total_findings INTEGER DEFAULT 0,
                verified_count INTEGER DEFAULT 0,
                avg_confidence REAL DEFAULT 0,
                reputation_score REAL DEFAULT 0,
                tier TEXT DEFAULT 'free',
                joined_at TEXT,
                last_active TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS researcher_cwes (
                user_id TEXT, cwe_id TEXT, cnt INTEGER,
                PRIMARY KEY (user_id, cwe_id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS activity_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT, action TEXT, cve_id TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()

    def record_activity(self, user_id: str, action: str, cve_id: str = None, finding=None):
        conn = sqlite3.connect(self.DB_PATH)
        conn.execute(
            "INSERT INTO activity_log (user_id, action, cve_id) VALUES (?, ?, ?)",
            (user_id, action, cve_id)
        )
        # Upsert stats
        now = datetime.now(timezone.utc).isoformat()
        row = conn.execute("SELECT * FROM researcher_stats WHERE user_id=?", (user_id,)).fetchone()
        if row:
            conn.execute("""
                UPDATE researcher_stats SET
                  total_findings = total_findings + 1,
                  last_active = ?, verified_count = verified_count + ?
                WHERE user_id=?
            """, (now, 1 if finding and finding.get("is_verified") else 0, user_id))
        else:
            conn.execute("""
                INSERT INTO researcher_stats
                  (user_id,total_findings,verified_count,reputation_score,tier,joined_at,last_active)
                VALUES (?,1,?,5.0,'free',?,?)
            """, (user_id, 1 if finding and finding.get("is_verified") else 0, now, now))
        if finding and finding.get("cwe_id"):
            conn.execute("""
                INSERT INTO researcher_cwes (user_id, cwe_id, cnt)
                VALUES (?, ?, 1)
                ON CONFLICT DO UPDATE SET cnt = cnt + 1
            """, (user_id, finding["cwe_id"]))
        conn.commit()

    def compute_reputation(self, user_id: str) -> float:
        conn = sqlite3.connect(self.DB_PATH)
        row = conn.execute("SELECT * FROM researcher_stats WHERE user_id=?", (user_id,)).fetchone()
        if not row:
            return 0.0
        total = row["total_findings"] or 0
        verified = row["verified_count"] or 0
        trust = min(verified / 10.0, 1.0) * 40  # up to 40 pts from verified findings
        volume = min(total / 50.0, 1.0) * 20  # up to 20 pts from volume
        cwe_spread = min(conn.execute(
            "SELECT COUNT(DISTINCT cwe_id) FROM researcher_cwes WHERE user_id=?", (user_id,)
        ).fetchone()[0] / 10.0, 1.0) * 20  # up to 20 pts from CWE breadth
        recency = 0
        if row["last_active"]:
            days = (datetime.now(timezone.utc) - datetime.fromisoformat(row["last_active"])).days
            recency = max(0, 20 - days)
        score = trust + volume + cwe_spread + recency
        conn.execute("UPDATE researcher_stats SET reputation_score=? WHERE user_id=?", (score, user_id))
        conn.commit()
        return round(score, 2)

    def get_leaderboard(self, limit: int = 20) -> list[LeaderboardEntry]:
        conn = sqlite3.connect(self.DB_PATH)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT s.*, c.cwe_id,
                   ROW_NUMBER() OVER (ORDER BY reputation_score DESC) as rank
            FROM researcher_stats s
            LEFT JOIN (
                SELECT user_id, cwe_id FROM researcher_cwes
                WHERE (user_id, cnt) IN (
                    SELECT user_id, MAX(cnt) FROM researcher_cwes GROUP BY user_id
                )
            ) c ON c.user_id = s.user_id
            ORDER BY reputation_score DESC LIMIT ?
        """, (limit,)).fetchall()
        return [
            LeaderboardEntry(
                rank=r["rank"], user_id=r["user_id"],
                score=round(r["reputation_score"], 1),
                verified_count=r["verified_count"] or 0,
                total_findings=r["total_findings"] or 0,
                top_cwe=r["cwe_id"] or "N/A",
                tier=r["tier"] or "free",
            )
            for r in rows
        ]

    def get_profile(self, user_id: str) -> ResearcherProfile:
        conn = sqlite3.connect(self.DB_PATH)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM researcher_stats WHERE user_id=?", (user_id,)).fetchone()
        if not row:
            return None
        cwes = conn.execute("""
            SELECT cwe_id, cnt FROM researcher_cwes
            WHERE user_id=? ORDER BY cnt DESC LIMIT 5
        """, (user_id,)).fetchall()
        return ResearcherProfile(
            user_id=row["user_id"], total_findings=row["total_findings"] or 0,
            verified_findings=row["verified_count"] or 0,
            avg_confidence=round(row["reputation_score"] / 20.0, 2),
            top_cwes=[(r["cwe_id"], r["cnt"]) for r in cwes],
            reputation_score=round(row["reputation_score"], 2),
            tier=row["tier"] or "free",
            joined_at=row["joined_at"] or "",
            last_active=row["last_active"] or "",
        )

def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--leaderboard", action="store_true")
    p.add_argument("--profile", help="User ID")
    p.add_argument("--record", help="User ID")
    p.add_argument("--action", default="viewed")
    args = p.parse_args()

    lb = ResearcherLeaderboard()

    if args.record:
        lb.record_activity(args.record, args.action)
        score = lb.compute_reputation(args.record)
        print(f"[+] Activity recorded for {args.record} | Rep: {score}")

    if args.leaderboard:
        entries = lb.get_leaderboard()
        print(f"\n{'Rank':<6} {'User':<20} {'Score':<8} {'Verified':<10} {'Total':<8} {'Top CWE':<10} {'Tier'}")
        print("-" * 80)
        for e in entries:
            print(f"{e.rank:<6} {e.user_id:<20} {e.score:<8.1f} {e.verified_count:<10} {e.total_findings:<8} {e.top_cwe:<10} {e.tier}")

    if args.profile:
        p = lb.get_profile(args.profile)
        if p:
            print(f"\nResearcher: {p.user_id} | Rep: {p.reputation_score} | Tier: {p.tier}")
            print(f"  Findings: {p.total_findings} total, {p.verified_findings} verified")
            print(f"  Top CWEs: {p.top_cwes}")
            print(f"  Joined: {p.joined_at} | Last active: {p.last_active}")
        else:
            print(f"[!] No profile for {args.profile}")

if __name__ == "__main__":
    main()
