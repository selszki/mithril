#!/usr/bin/env python3
"""
RedFlag Code Review Engine — Orchestrates full review pipeline.
Receives submissions, runs analysis, stores results, fires alerts.
"""
import os, sqlite3, json, time
from datetime import datetime, timezone
from typing import Optional
from dataclasses import asdict
import uuid

from models import (
    CodeSubmission, ReviewJob, CodeAnalysisResult, CodeIssue,
    IssueSeverity, IssueType,
)
from logging_config import get_logger
log = get_logger("codereview.engine")
from agent_registry import (
    get_agent, update_heartbeat, AgentStatus, record_commit,
    detect_regression,
)
from monitor.alerter import create_alert, AlertType, AlertSeverity
from .analyzer import CodeAnalyzer, AnalysisConfig
from .comparator import CodeComparator
from .reference_db.chroma_store import ChromaStore


def _db_path() -> str:
    return os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


def _init_db() -> None:
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS code_review_jobs (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            status TEXT DEFAULT 'queued',
            language TEXT,
            file_path TEXT,
            code_preview TEXT,
            submitted_at TEXT NOT NULL,
            completed_at TEXT,
            result_json TEXT,
            processing_time_ms INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS code_review_reports (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            file_path TEXT,
            commit_hash TEXT,
            language TEXT,
            overall_score REAL,
            issues_json TEXT,
            recommendations_json TEXT,
            processing_time_ms INTEGER,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


class ReviewEngine:
    """
    Orchestrates the full code review pipeline:
    1. Validate agent registration
    2. Enqueue review job
    3. Run analyzer + comparator
    4. Store result
    5. Fire alert if threshold breached
    """

    def __init__(self):
        _init_db()
        self.store = ChromaStore()
        self.analyzer = CodeAnalyzer(
            comparator=CodeComparator(store=self.store),
            store=self.store,
        )

    def submit(self, submission: CodeSubmission) -> ReviewJob:
        """Enqueue a code submission for review."""
        job_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        preview = submission.code[:200]

        conn = sqlite3.connect(_db_path())
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO code_review_jobs
            (id, agent_id, status, language, file_path, code_preview, submitted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (job_id, submission.agent_id, "queued", submission.language,
              submission.file_path, preview, now))
        conn.commit()
        conn.close()

        # Process asynchronously in background
        import threading
        t = threading.Thread(target=self._process, args=(job_id, submission), daemon=True)
        t.start()

        return ReviewJob(
            id=job_id,
            agent_id=submission.agent_id,
            status="queued",
            submitted_at=datetime.fromisoformat(now),
            language=submission.language,
            file_path=submission.file_path,
            code_preview=preview,
        )

    def _process(self, job_id: str, submission: CodeSubmission) -> None:
        """Process a review job (runs in background thread)."""
        start = time.time()
        try:
            # Verify agent
            agent = get_agent(submission.agent_id)
            if not agent:
                self._fail_job(job_id, "Agent not found")
                return
            update_heartbeat(submission.agent_id, AgentStatus.ACTIVE, f"reviewing {submission.file_path}")

            # Run analysis
            result = self.analyzer.analyze(
                submission.code,
                submission.language,
                submission.file_path,
            )

            # Run reference comparison
            comparator = CodeComparator(store=self.store)
            comparison = comparator.compare(submission.code, submission.language)

            # Compute per-dimension scores for history recording
            severity_scores = {"critical": 0, "high": 25, "medium": 60, "low": 85, "info": 95}
            sec_score = min(100, max(0, 100 - sum(
                severity_scores.get(i.severity.value, 50) for i in result.issues
            )))

            # Build recommendations
            recommendations = []
            if not result.passed_security:
                recommendations.append("Security threshold not met — fix critical issues before deploying")
            if result.critical_count > 0:
                recommendations.append(f"Fix {result.critical_count} critical security issue(s) immediately")
            for issue in result.issues[:5]:
                recommendations.append(f"[{issue.severity.value.upper()}] {issue.suggestion}")

            # Store report
            self._store_report(job_id, submission, result, comparison, recommendations, start)

            # Fire alerts if needed
            self._check_alerts(submission.agent_id, result, comparison, agent.review_threshold)

            # Record commit in history for regression tracking
            ref_score = comparison.get("overall_score", 50.0)
            record_commit(
                agent_id=submission.agent_id,
                commit_hash=submission.commit_hash,
                file_path=submission.file_path,
                language=submission.language,
                overall_score=result.overall_score,
                security_score=sec_score,
                style_score=None,
                architecture_score=None,
                reference_score=ref_score,
                critical_count=result.critical_count,
                high_count=result.high_count,
                medium_count=result.medium_count,
                job_id=job_id,
            )

            # Check for regression and fire alert if needed
            self._check_regression_alert(submission.agent_id, agent.review_threshold)

            self._complete_job(job_id, result, start)

        except Exception as e:
            self._fail_job(job_id, str(e))

    def _store_report(
        self, job_id: str, submission: CodeSubmission,
        result, comparison, recommendations: list[str], start: float,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        conn = sqlite3.connect(_db_path())
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO code_review_reports
            (id, job_id, agent_id, file_path, commit_hash, language,
             overall_score, issues_json, recommendations_json, processing_time_ms, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            str(uuid.uuid4()), job_id, submission.agent_id,
            submission.file_path, submission.commit_hash or "",
            submission.language,
            result.overall_score,
            json.dumps([asdict(i) for i in result.issues]),
            json.dumps(recommendations),
            int((time.time() - start) * 1000),
            now,
        ))
        conn.commit()
        conn.close()

    def _check_alerts(
        self, agent_id: str, result, comparison,
        threshold: float,
    ) -> None:
        """Fire RedFlag alerts for critical findings."""
        entry_id = 0  # agent-scoped entries use id 0

        if result.critical_count > 0:
            create_alert(
                entry_id=entry_id,
                alert_type=AlertType.AGENT_SECURITY_VULNERABILITY,
                severity=AlertSeverity.CRITICAL,
                message=f"Agent {agent_id[:8]} has {result.critical_count} critical security issue(s)",
                findings=result.critical_count,
            )

        if result.overall_score < threshold:
            create_alert(
                entry_id=entry_id,
                alert_type=AlertType.AGENT_CODE_LOW_SCORE,
                severity=AlertSeverity.HIGH,
                message=f"Agent {agent_id[:8]} code scored {result.overall_score}/100 (below threshold {threshold})",
                findings=1,
            )

        high_architectural = [i for i in result.issues
                              if i.type == IssueType.ARCHITECTURE_SMELL
                              and i.severity in (IssueSeverity.HIGH, IssueSeverity.CRITICAL)]
        if high_architectural:
            create_alert(
                entry_id=entry_id,
                alert_type=AlertType.AGENT_ARCHITECTURE_ANTI_PATTERN,
                severity=AlertSeverity.MEDIUM,
                message=f"Agent {agent_id[:8]} has {len(high_architectural)} architectural issue(s)",
                findings=len(high_architectural),
            )

    def _check_regression_alert(self, agent_id: str, threshold: float) -> None:
        """Detect score regression and fire an alert if threshold is breached."""
        result = detect_regression(agent_id, window_size=5, score_delta_threshold=10.0)
        if result.regression_detected:
            create_alert(
                entry_id=0,
                alert_type=AlertType.AGENT_CODE_LOW_SCORE,
                severity=AlertSeverity.HIGH,
                message=(
                    f"Agent {agent_id[:8]} score regression: "
                    f"{result.previous_score:.0f}→{result.current_score:.0f} "
                    f"(Δ{result.score_delta:+.1f}, {result.streak_length}x declining trend)"
                ),
                findings=1,
            )

    def _complete_job(self, job_id: str, result, start: float) -> None:
        conn = sqlite3.connect(_db_path())
        cur = conn.cursor()
        cur.execute("""
            UPDATE code_review_jobs SET status='done', completed_at=?, processing_time_ms=? WHERE id=?
        """, (datetime.now(timezone.utc).isoformat(), int((time.time() - start) * 1000), job_id))
        conn.commit()
        conn.close()

    def _fail_job(self, job_id: str, error: str) -> None:
        conn = sqlite3.connect(_db_path())
        cur = conn.cursor()
        cur.execute("""
            UPDATE code_review_jobs SET status='failed', result_json=? WHERE id=?
        """, (json.dumps({"error": error}), job_id))
        conn.commit()
        conn.close()

    def get_result(self, job_id: str) -> Optional[CodeAnalysisResult]:
        """Get the result of a completed review job."""
        conn = sqlite3.connect(_db_path())
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM code_review_reports WHERE job_id = ?", (job_id,))
        r = cur.fetchone()
        conn.close()

        if not r:
            return None

        issues = [CodeIssue(**j) for j in json.loads(r["issues_json"] or "[]")]
        recommendations = json.loads(r["recommendations_json"] or "[]")

        return CodeAnalysisResult(
            job_id=job_id,
            agent_id=r["agent_id"],
            file_path=r["file_path"],
            commit_hash=r["commit_hash"] or None,
            language=r["language"],
            overall_score=r["overall_score"],
            issues=issues,
            reference_comparisons=[],  # could expand
            recommendations=recommendations,
            processing_time_ms=r["processing_time_ms"] or 0,
            created_at=datetime.fromisoformat(r["created_at"]),
        )

    def get_reports(self, agent_id: Optional[str] = None, limit: int = 50) -> list[dict]:
        """Get historical review reports."""
        conn = sqlite3.connect(_db_path())
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        if agent_id:
            cur.execute(
                "SELECT * FROM code_review_reports WHERE agent_id = ? ORDER BY created_at DESC LIMIT ?",
                (agent_id, limit),
            )
        else:
            cur.execute("SELECT * FROM code_review_reports ORDER BY created_at DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]


if __name__ == "__main__":
    engine = ReviewEngine()
    print("=== Review Engine initialized ===")
    print(f"  Reference DB stats: {engine.store.get_stats()}")