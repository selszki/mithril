#!/usr/bin/env python3
"""
MITHRIL Self-Improvement Loop
Runs continuous quality improvement cycles across all products.
Scheduled daily + on-demand. Spawns child Zo sessions for parallel persona audits.
"""
import os, json, time, sqlite3
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, asdict
from typing import Optional

from forge.models import CycleState, AuditResult, ImprovementReport
from forge.engine import MITHRILEngine
from forge.cicd import MITHRILPipeline


DB_PATH = os.environ.get("FORGE_DB", "/tmp/forge.db")


@dataclass
class ProductProfile:
    name: str
    path: str
    schedule: str  # cron expression
    auditor_persona: str
    enabled: bool = False
    auto_fix: bool = True  # apply fixes automatically?
    escalate_threshold: str = "CRITICAL"  # severity that escalates to human review


class SelfImprovementLoop:
    """
    Continuous improvement loop. Runs scheduled cycles across all enabled products.
    Each cycle: pre-commit → persona audit → score → fix → verify → deploy.
    """

    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self.engine = MITHRILEngine()
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS products (
                name TEXT PRIMARY KEY,
                path TEXT NOT NULL,
                enabled INTEGER DEFAULT 1,
                schedule TEXT DEFAULT 'daily',
                auditor_persona TEXT,
                auto_fix INTEGER DEFAULT 1,
                escalate_threshold TEXT DEFAULT 'CRITICAL'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS improvement_cycles (
                id TEXT PRIMARY KEY,
                product TEXT NOT NULL,
                state TEXT NOT NULL,
                score_before REAL,
                score_after REAL,
                improvement_pct REAL,
                findings_count INTEGER,
                fixes_count INTEGER,
                triggered_by TEXT,
                started_at TEXT,
                finished_at TEXT,
                escalated_to TEXT,
                FOREIGN KEY (product) REFERENCES products(name)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_history (
                id TEXT PRIMARY KEY,
                cycle_id TEXT,
                auditor TEXT NOT NULL,
                file TEXT,
                line INTEGER,
                pattern_id TEXT,
                severity TEXT,
                status TEXT,  -- open | fixed | dismissed
                fixed_at TEXT,
                FOREIGN KEY (cycle_id) REFERENCES improvement_cycles(id)
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cycles_product ON improvement_cycles(product, started_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_cycle ON audit_history(cycle_id)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS fp_classifications (
                pattern_id TEXT NOT NULL,
                file_pattern TEXT NOT NULL,
                severity_adjustment REAL DEFAULT 0.0,
                confirmed_by TEXT DEFAULT 'human',
                classified_at TEXT NOT NULL,
                PRIMARY KEY (pattern_id, file_pattern)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS product_targets (
                product TEXT PRIMARY KEY,
                score_floor REAL DEFAULT 80.0,
                critical_floor INTEGER DEFAULT 0,
                high_floor INTEGER DEFAULT 2,
                notify_on_drop INTEGER DEFAULT 1
            )
        """)
        conn.commit()
        conn.close()

    # ── Product management ─────────────────────────────────────────────────

    def register_product(self, profile: ProductProfile):
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            INSERT OR REPLACE INTO products (name, path, enabled, schedule, auditor_persona, auto_fix, escalate_threshold)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            profile.name, profile.path, int(profile.enabled), profile.schedule,
            profile.auditor_persona, int(profile.auto_fix), profile.escalate_threshold,
        ))
        conn.commit()
        conn.close()

    def get_products(self, enabled_only=True) -> list[ProductProfile]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        q = "SELECT * FROM products"
        if enabled_only:
            q += " WHERE enabled=1"
        cur.execute(q)
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
        return [ProductProfile(
            name=r["name"],
            path=r["path"],
            enabled=bool(r["enabled"]),
            schedule=r.get("schedule", "daily"),
            auditor_persona=r.get("auditor_persona", ""),
            auto_fix=bool(r.get("auto_fix", 1)),
            escalate_threshold=r.get("escalate_threshold", "CRITICAL"),
        ) for r in rows]

    # ── Cycle management ───────────────────────────────────────────────────

    def start_cycle(self, product: str, triggered_by: str = "schedule") -> str:
        cycle_id = f"cyc-{product}-{int(time.time())}"
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            INSERT INTO improvement_cycles (id, product, state, triggered_by, started_at)
            VALUES (?, ?, ?, ?, ?)
        """, (cycle_id, product, CycleState.RUNNING.value, triggered_by, datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()
        return cycle_id

    def update_cycle(self, cycle_id: str, **kwargs):
        conn = sqlite3.connect(self.db_path)
        for k, v in kwargs.items():
            col = k if k not in ("score_before", "score_after") else k
            conn.execute(f"UPDATE improvement_cycles SET {col}=? WHERE id=?", (str(v) if v is not None else None, cycle_id))
        conn.commit()
        conn.close()

    def complete_cycle(self, cycle_id: str, state: CycleState, **kwargs):
        updates = {"state": state.value, "finished_at": datetime.now(timezone.utc).isoformat()}
        updates.update(kwargs)
        self.update_cycle(cycle_id, **updates)

    # ── Run improvement cycle ──────────────────────────────────────────────

    def run_cycle(self, product_profile: ProductProfile, triggered_by: str = "schedule") -> ImprovementReport:
        cycle_id = self.start_cycle(product_profile.name, triggered_by)
        pipeline = MITHRILPipeline(product_profile.path, product_profile.name)

        cycle_start = datetime.now(timezone.utc)
        report: Optional[ImprovementReport] = None

        try:
            # Run full improvement cycle
            result = pipeline.run_full_cycle(product_profile.auditor_persona)
            report = ImprovementReport(
                id=cycle_id,
                product=product_profile.name,
                outcome=result.get("outcome", "unknown"),
                score_before=result.get("audit_result", {}).get("score_before", 0.0),
                score_after=result.get("audit_result", {}).get("score_after", 0.0),
                improvement_pct=result.get("audit_result", {}).get("improvement_pct", 0.0),
                findings_addressed=len(result.get("audit_result", {}).get("findings", [])),
                fixes_applied=len(result.get("audit_result", {}).get("fixes", [])),
                duration_ms=result.get("duration_ms", 0),
                stages=[s.get("id", s.get("name", "unknown")) for s in result.get("stages", [])],
                findings=[],  # summary only
            )

            state = CycleState.IMPROVED if result["outcome"] in ("improved_deployed", "clean_deploy") else CycleState.FAILED

            self.complete_cycle(
                cycle_id, state,
                score_before=result.get("audit_result", {}).get("score_before"),
                score_after=result.get("audit_result", {}).get("score_after"),
                improvement_pct=result.get("audit_result", {}).get("improvement_pct"),
                findings_count=len(result.get("audit_result", {}).get("findings", [])),
                fixes_count=len(result.get("audit_result", {}).get("fixes", [])),
            )

        except Exception as e:
            self.complete_cycle(cycle_id, CycleState.FAILED, escalated_to=str(e))

        return report

    # ── Schedule loop ─────────────────────────────────────────────────────

    def run_all_due(self, triggered_by: str = "schedule") -> list[ImprovementReport]:
        """Run cycles for all enabled products that are due."""
        products = self.get_products(enabled_only=True)
        reports = []

        for profile in products:
            try:
                report = self.run_cycle(profile, triggered_by)
                reports.append(report)
            except Exception as e:
                print(f"[Forge] Cycle failed for {profile.name}: {e}")

        return reports

    # ── Analytics ────────────────────────────────────────────────────────

    def get_analytics(self, product: Optional[str] = None, days: int = 30) -> dict:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        since = datetime.now(timezone.utc) - timedelta(days=days)
        q = "SELECT * FROM improvement_cycles WHERE started_at > ?"
        params = [since.isoformat()]
        if product:
            q += " AND product = ?"
            params.append(product)

        cur.execute(q, params)
        cycles = [dict(r) for r in cur.fetchall()]
        conn.close()

        if not cycles:
            return {"total_cycles": 0, "by_outcome": {}, "avg_improvement_pct": 0, "top_finding_patterns": []}

        improved = [c for c in cycles if c["state"] == CycleState.IMPROVED.value]
        total_improvement = sum(c.get("improvement_pct", 0) or 0 for c in cycles)
        avg_score_before = sum(c.get("score_before", 0) or 0 for c in cycles) / len(cycles)
        avg_score_after = sum(c.get("score_after", 0) or 0 for c in cycles) / len(cycles)

        return {
            "total_cycles": len(cycles),
            "cycles_improved": len(improved),
            "by_outcome": {
                c["state"]: sum(1 for r in cycles if r["state"] == c["state"])
                for c in cycles
            },
            "avg_score_before": round(avg_score_before, 2),
            "avg_score_after": round(avg_score_after, 2),
            "avg_improvement_pct": round(total_improvement / len(cycles), 1),
        }

    def get_finding_trends(self, product: str, days: int = 30) -> list[dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        since = datetime.now(timezone.utc) - timedelta(days=days)
        cur.execute("""
            SELECT pattern_id, severity, COUNT(*) as count, SUM(CASE WHEN status='fixed' THEN 1 ELSE 0 END) as fixed
            FROM audit_history
            WHERE cycle_id IN (SELECT id FROM improvement_cycles WHERE product=? AND started_at>?)
            GROUP BY pattern_id, severity
            ORDER BY count DESC
        """, (product, since.isoformat()))
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
        return rows


if __name__ == "__main__":
    loop = SelfImprovementLoop()

    import argparse
    parser = argparse.ArgumentParser(description="MITHRIL Self-Improvement Loop")
    parser.add_argument("--register", nargs=7, metavar=("NAME", "PATH", "SCHEDULE", "AUDITOR", "AUTO_FIX", "THRESHOLD", "ENABLED"),
        help="Register a product: name path schedule auditor auto_fix(0/1) threshold(CRITICAL/HIGH) enabled(0/1)")
    parser.add_argument("--run-all", action="store_true", help="Run all enabled products")
    parser.add_argument("--run", metavar="PRODUCT", help="Run cycle for specific product")
    parser.add_argument("--analytics", metavar="PRODUCT", nargs="?", const="", help="Show analytics for product")
    args = parser.parse_args()

    if args.register:
        name, path, sched, auditor, auto_fix, threshold, enabled = args.register
        loop.register_product(ProductProfile(
            name=name, path=path, enabled=bool(int(enabled)),
            schedule=sched, auditor_persona=auditor,
            auto_fix=bool(int(auto_fix)), escalate_threshold=threshold,
        ))
        print(f"[Forge] Registered {name}")

    elif args.run_all:
        reports = loop.run_all_due()
        for r in reports:
            print(f"{r.product}: {r.outcome} | Score {r.score_before:.1f}→{r.score_after:.1f} ({r.improvement_pct:.1f}% improvement)")

    elif args.run:
        profile = next((p for p in loop.get_products() if p.name == args.run), None)
        if not profile:
            print(f"[Forge] Product not found: {args.run}")
            sys.exit(1)
        report = loop.run_cycle(profile)
        print(json.dumps(asdict(report), indent=2, default=str))

    elif args.analytics is not None:
        product = args.analytics if args.analytics else None
        stats = loop.get_analytics(product)
        print(json.dumps(stats, indent=2, default=str))