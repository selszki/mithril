#!/usr/bin/env python3
"""
RedFlag Agent Registry — SQLite-backed agent profile store.
Tracks agent registration, heartbeats, dormant detection, and commit history for regression analysis.
"""
import os, sqlite3, hashlib, hmac, secrets
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass, asdict

from models import (
    AgentProfile, AgentRegisterRequest, AgentHeartbeat,
    AgentStatus,
)


def _db_path() -> str:
    return os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


def _init_db() -> None:
    """Initialize agent registry tables."""
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            owner_email TEXT NOT NULL,
            repo_url TEXT,
            language TEXT NOT NULL,
            framework TEXT,
            capabilities TEXT DEFAULT '[]',
            status TEXT DEFAULT 'active',
            registered_at TEXT NOT NULL,
            last_heartbeat TEXT,
            review_threshold REAL DEFAULT 60.0,
            tags TEXT DEFAULT '[]',
            agent_secret_hash TEXT,
            active_task TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS agent_commit_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            commit_hash TEXT,
            file_path TEXT,
            language TEXT,
            overall_score REAL NOT NULL,
            security_score REAL,
            style_score REAL,
            architecture_score REAL,
            reference_score REAL,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            job_id TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (agent_id) REFERENCES agents(id)
        )
    """)
    # Index for fast history lookups
    cur.execute("""
        CREATE INDEX IF NOT EXISTS idx_commit_history_agent
        ON agent_commit_history(agent_id, created_at DESC)
    """)
    conn.commit()
    conn.close()


def _row_to_agent(row: sqlite3.Row) -> AgentProfile:
    """Convert a DB row to an AgentProfile."""
    import json
    return AgentProfile(
        id=row["id"],
        name=row["name"],
        owner_email=row["owner_email"],
        repo_url=row["repo_url"],
        language=row["language"],
        framework=row["framework"],
        capabilities=json.loads(row["capabilities"] or "[]"),
        status=AgentStatus(row["status"]),
        registered_at=datetime.fromisoformat(row["registered_at"]),
        last_heartbeat=datetime.fromisoformat(row["last_heartbeat"]) if row["last_heartbeat"] else None,
        review_threshold=row["review_threshold"] or 60.0,
        tags=json.loads(row["tags"] or "[]"),
        agent_secret_hash=row["agent_secret_hash"],
    )


# ── Registration ────────────────────────────────────────────────────────────

def register_agent(request: AgentRegisterRequest) -> AgentProfile:
    """Register a new autonomous coding agent."""
    _init_db()
    agent_id = secrets.token_hex(16)
    now = datetime.now(timezone.utc).isoformat()
    secret = secrets.token_hex(32)
    secret_hash = hashlib.sha256(secret.encode()).hexdigest()

    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO agents (id, name, owner_email, repo_url, language, framework,
                           capabilities, status, registered_at, review_threshold, tags, agent_secret_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        agent_id, request.name, request.owner_email, request.repo_url or "",
        request.language, request.framework or "",
        json.dumps(request.capabilities), AgentStatus.ACTIVE.value,
        now, request.review_threshold, json.dumps(request.tags), secret_hash,
    ))
    conn.commit()
    conn.close()

    profile = AgentProfile(
        id=agent_id,
        name=request.name,
        owner_email=request.owner_email,
        repo_url=request.repo_url,
        language=request.language,
        framework=request.framework,
        capabilities=request.capabilities,
        status=AgentStatus.ACTIVE,
        registered_at=datetime.fromisoformat(now),
        review_threshold=request.review_threshold,
        tags=request.tags,
        agent_secret_hash=secret_hash,
    )
    return profile


def get_agent(agent_id: str) -> Optional[AgentProfile]:
    """Get agent by ID."""
    _init_db()
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM agents WHERE id = ?", (agent_id,))
    row = cur.fetchone()
    conn.close()
    if row:
        return _row_to_agent(row)
    return None


def list_agents(status: Optional[AgentStatus] = None) -> list[AgentProfile]:
    """List all registered agents, optionally filtered by status."""
    _init_db()
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if status:
        cur.execute("SELECT * FROM agents WHERE status = ? ORDER BY registered_at DESC", (status.value,))
    else:
        cur.execute("SELECT * FROM agents ORDER BY registered_at DESC")
    rows = cur.fetchall()
    conn.close()
    return [_row_to_agent(r) for r in rows]


def deregister_agent(agent_id: str) -> bool:
    """Revoke an agent (mark as revoked, don't delete)."""
    _init_db()
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute(
        "UPDATE agents SET status = ? WHERE id = ?",
        (AgentStatus.REVOKED.value, agent_id),
    )
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return affected > 0


# ── Heartbeat ────────────────────────────────────────────────────────────────

def update_heartbeat(
    agent_id: str,
    status: AgentStatus = AgentStatus.ACTIVE,
    active_task: Optional[str] = None,
) -> bool:
    """Update heartbeat timestamp and status for an agent."""
    _init_db()
    now = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("""
        UPDATE agents
        SET last_heartbeat = ?, status = ?, active_task = ?
        WHERE id = ?
    """, (now, status.value, active_task or "", agent_id))
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return affected > 0


# ── Dormant Detection ───────────────────────────────────────────────────────

def get_dormant_agents(threshold_hours: int = 24) -> list[AgentProfile]:
    """Find agents that have missed their heartbeat beyond threshold."""
    _init_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=threshold_hours)).isoformat()
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT * FROM agents
        WHERE status = 'active'
          AND (last_heartbeat IS NULL OR last_heartbeat < ?)
        ORDER BY last_heartbeat ASC
    """, (cutoff,))
    rows = cur.fetchall()
    conn.close()
    return [_row_to_agent(r) for r in rows]


def validate_agent_secret(agent_id: str, secret: str) -> bool:
    """Validate an agent's secret token."""
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT agent_secret_hash FROM agents WHERE id = ?", (agent_id,))
    row = cur.fetchone()
    conn.close()
    if not row or not row["agent_secret_hash"]:
        return False
    return hmac.compare_digest(row["agent_secret_hash"], hashlib.sha256(secret.encode()).hexdigest())


# ── Commit History ───────────────────────────────────────────────────────────

def record_commit(
    agent_id: str,
    commit_hash: Optional[str],
    file_path: str,
    language: str,
    overall_score: float,
    security_score: float,
    style_score: float,
    architecture_score: float,
    reference_score: float,
    critical_count: int = 0,
    high_count: int = 0,
    medium_count: int = 0,
    job_id: Optional[str] = None,
) -> int:
    """
    Record a commit's scores in the agent's history for regression tracking.
    Returns the row ID of the new record.
    """
    _init_db()
    now = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO agent_commit_history
        (agent_id, commit_hash, file_path, language, overall_score,
         security_score, style_score, architecture_score, reference_score,
         critical_count, high_count, medium_count, job_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        agent_id, commit_hash or "", file_path, language,
        overall_score, security_score, style_score, architecture_score, reference_score,
        critical_count, high_count, medium_count, job_id or "", now,
    ))
    conn.commit()
    record_id = cur.lastrowid
    conn.close()
    return record_id


@dataclass
class RegressionResult:
    agent_id: str
    regression_detected: bool
    previous_score: Optional[float]
    current_score: float
    score_delta: float
    streak_direction: str  # "improving" | "regressing" | "stable"
    streak_length: int
    trend_threshold: float
    commit_history: list[dict]


def detect_regression(
    agent_id: str,
    window_size: int = 5,
    score_delta_threshold: float = 10.0,
) -> RegressionResult:
    """
    Detect score regression across an agent's recent commit history.

    Args:
        agent_id: The agent to analyze
        window_size: How many recent commits to consider for trend
        score_delta_threshold: Points of score drop to trigger regression alert

    Returns RegressionResult with detected regression, score delta, and streak direction.
    """
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT overall_score, security_score, style_score, architecture_score,
               reference_score, created_at, commit_hash
        FROM agent_commit_history
        WHERE agent_id = ?
        ORDER BY created_at DESC
        LIMIT ?
    """, (agent_id, window_size * 2))  # fetch extra in case some are filtered
    rows = cur.fetchall()
    conn.close()

    if len(rows) < 2:
        return RegressionResult(
            agent_id=agent_id,
            regression_detected=False,
            previous_score=None,
            current_score=None,
            score_delta=0.0,
            streak_direction="stable",
            streak_length=0,
            trend_threshold=score_delta_threshold,
            commit_history=[],
        )

    # Build list of (score, timestamp) sorted oldest→newest for trend analysis
    history = []
    for r in reversed(rows):
        history.append({
            "score": r["overall_score"],
            "security_score": r["security_score"],
            "commit_hash": r["commit_hash"],
            "created_at": r["created_at"],
        })

    # Use window_size most recent commits for trend
    recent = history[-window_size:] if len(history) >= window_size else history
    current_score = recent[-1]["score"]
    previous_score = recent[0]["score"]
    score_delta = current_score - previous_score

    # Compute streak: count consecutive improving or regressing commits
    streak_length = 1
    streak_direction = "stable"
    if len(recent) >= 2:
        improving = score_delta > 0
        # Check if each commit moved in the same direction
        for i in range(1, len(recent)):
            diff = recent[i]["score"] - recent[i-1]["score"]
            if (diff > 0 and improving) or (diff < 0 and not improving):
                streak_length += 1
            else:
                break
        streak_direction = "improving" if improving else "regressing"

    regression = (
        score_delta < -score_delta_threshold
        and streak_direction == "regressing"
        and len(recent) >= 2
    )

    return RegressionResult(
        agent_id=agent_id,
        regression_detected=regression,
        previous_score=previous_score,
        current_score=current_score,
        score_delta=round(score_delta, 2),
        streak_direction=streak_direction,
        streak_length=streak_length,
        trend_threshold=score_delta_threshold,
        commit_history=recent,
    )


def get_agent_score_trend(agent_id: str, limit: int = 20) -> list[dict]:
    """Get the score history for an agent (oldest first)."""
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT overall_score, security_score, reference_score, created_at, commit_hash, file_path
        FROM agent_commit_history
        WHERE agent_id = ?
        ORDER BY created_at ASC
        LIMIT ?
    """, (agent_id, limit))
    rows = cur.fetchall()
    conn.close()
    return [
        {
            "score": r["overall_score"],
            "security_score": r["security_score"],
            "reference_score": r["reference_score"],
            "commit_hash": r["commit_hash"],
            "file_path": r["file_path"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def get_agent_avg_scores(agent_id: str, window_commits: int = 10) -> dict:
    """Get average scores across the last N commits for an agent."""
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT
            AVG(overall_score) as avg_overall,
            AVG(security_score) as avg_security,
            AVG(style_score) as avg_style,
            AVG(architecture_score) as avg_architecture,
            AVG(reference_score) as avg_reference,
            COUNT(*) as commit_count,
            MIN(created_at) as first_commit,
            MAX(created_at) as last_commit
        FROM (
            SELECT overall_score, security_score, style_score,
                   architecture_score, reference_score, created_at
            FROM agent_commit_history
            WHERE agent_id = ?
            ORDER BY created_at DESC
            LIMIT ?
        )
    """, (agent_id, window_commits))
    row = cur.fetchone()
    conn.close()
    if not row or row["commit_count"] == 0:
        return {"avg_overall": None, "commit_count": 0}
    return {
        "avg_overall": round(row["avg_overall"] or 0, 2),
        "avg_security": round(row["avg_security"] or 0, 2),
        "avg_style": round(row["avg_style"] or 0, 2),
        "avg_architecture": round(row["avg_architecture"] or 0, 2),
        "avg_reference": round(row["avg_reference"] or 0, 2),
        "commit_count": row["commit_count"],
        "first_commit": row["first_commit"],
        "last_commit": row["last_commit"],
    }


# ── Agent Leaderboard ────────────────────────────────────────────────────────

def get_agent_leaderboard(limit: int = 20, window_commits: int = 10) -> list[dict]:
    """
    Rank agents by average score over their recent window_commits.
    Returns agent ID, name, avg score, commit count, and trend direction.
    """
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT
            h.agent_id,
            a.name,
            AVG(h.overall_score) as avg_score,
            COUNT(*) as commit_count,
            MIN(h.created_at) as first_commit,
            MAX(h.created_at) as last_commit
        FROM agent_commit_history h
        JOIN agents a ON a.id = h.agent_id
        WHERE a.status = 'active'
        GROUP BY h.agent_id
        HAVING COUNT(*) >= 1
        ORDER BY avg_score DESC
        LIMIT ?
    """, (limit,))
    rows = cur.fetchall()
    conn.close()

    leaderboard = []
    for r in rows:
        # Compute trend per agent
        reg = detect_regression(r["agent_id"], window_size=min(5, max(2, r["commit_count"])))
        leaderboard.append({
            "agent_id": r["agent_id"],
            "name": r["name"],
            "avg_score": round(r["avg_score"], 2),
            "commit_count": r["commit_count"],
            "trend": reg.streak_direction,
            "score_delta": reg.score_delta,
            "first_commit": r["first_commit"],
            "last_commit": r["last_commit"],
        })

    return leaderboard


# Initialize on module load
_init_db()


import json  # noqa: E402