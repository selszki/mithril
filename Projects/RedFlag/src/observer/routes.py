#!/usr/bin/env python3
"""
RedFlag Observer Routes — Agent monitoring + code review.
All endpoints require X-API-Key header (from main RedFlag auth).
POST /observer/agents/dormant/alert also accepts X-Admin-Secret.
"""
import os, sqlite3, json, uuid, hmac
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, HTTPException, Request, Depends, Header

from models import (
    AgentRegisterRequest, AgentHeartbeat, CodeSubmission,
    AgentProfile, AgentStatus, AlertSeverity, AlertType,
)
from api.auth import validate_key, get_api_key, APIKey, KeyScope
from agent_registry import (
    register_agent, get_agent, list_agents, update_heartbeat,
    deregister_agent, get_dormant_agents, validate_agent_secret,
    AgentProfile as _AgentProfile,
    record_commit, detect_regression, get_agent_score_trend,
    get_agent_avg_scores, get_agent_leaderboard, RegressionResult,
)
from codereview.reference_db.indexer import build_index
from codereview.reference_db.chroma_store import ChromaStore
from codereview.review_engine import ReviewEngine
from monitor.alerter import create_alert


router = APIRouter(prefix="/observer", tags=["agent-observer"])


def _verify_admin(x_admin_secret: Optional[str] = Header(None)) -> bool:
    admin = os.environ.get("REDFLAG_ADMIN_SECRET", "")
    if not admin or not x_admin_secret:
        return False
    return hmac.compare_digest(admin, x_admin_secret)


def _require_api_key(x_api_key: str = Header(None)) -> APIKey:
    if not x_api_key:
        raise HTTPException(401, {"error": "missing_api_key", "message": "X-API-Key header is required"})
    key = validate_key(x_api_key)
    if not key:
        raise HTTPException(401, {"error": "invalid_api_key", "message": "Invalid or revoked API key"})
    return key


# ── Agent Registration ────────────────────────────────────────────────────
@router.post("/register")
async def register(
    request: AgentRegisterRequest,
    x_api_key: str = Header(None),
):
    """Register a new autonomous coding agent. Requires valid API key."""
    _require_api_key(x_api_key)
    agent = register_agent(request)
    return {"status": "registered", "agent": {
        "id": agent.id,
        "name": agent.name,
        "language": agent.language,
        "status": agent.status.value,
        "review_threshold": agent.review_threshold,
        "registered_at": agent.registered_at.isoformat(),
    }}


@router.get("/agents")
async def list_all_agents(
    status: Optional[str] = None,
    x_api_key: str = Header(None),
):
    """List all registered agents. Requires valid API key."""
    _require_api_key(x_api_key)
    s = AgentStatus(status) if status else None
    agents = list_agents(s)
    return {"agents": [{
        "id": a.id,
        "name": a.name,
        "language": a.language,
        "status": a.status.value,
        "last_heartbeat": a.last_heartbeat.isoformat() if a.last_heartbeat else None,
        "review_threshold": a.review_threshold,
    } for a in agents], "count": len(agents)}


@router.get("/agents/{agent_id}")
async def get_agent_details(
    agent_id: str,
    x_api_key: str = Header(None),
):
    """Get details for a specific agent. Requires valid API key."""
    _require_api_key(x_api_key)
    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(404, "Agent not found")
    return {"agent": {
        "id": agent.id,
        "name": agent.name,
        "owner_email": agent.owner_email,
        "language": agent.language,
        "framework": agent.framework,
        "capabilities": agent.capabilities,
        "status": agent.status.value,
        "registered_at": agent.registered_at.isoformat(),
        "last_heartbeat": agent.last_heartbeat.isoformat() if agent.last_heartbeat else None,
        "review_threshold": agent.review_threshold,
        "tags": agent.tags,
    }}


@router.post("/heartbeat")
async def heartbeat(
    body: AgentHeartbeat,
    x_api_key: str = Header(None),
):
    """Agent sends a heartbeat. Requires valid API key."""
    _require_api_key(x_api_key)
    ok = update_heartbeat(body.agent_id, body.status, body.active_task)
    if not ok:
        raise HTTPException(404, "Agent not found")
    return {"ok": True, "agent_id": body.agent_id, "timestamp": datetime.now(timezone.utc).isoformat()}


@router.delete("/agents/{agent_id}")
async def deregister(
    agent_id: str,
    x_agent_secret: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
):
    """Deregister an agent (admin or agent self with secret)."""
    # Must have either valid API key or correct agent secret
    if x_api_key:
        key = validate_key(x_api_key)
        if key and KeyScope.ADMIN in key.scopes:
            pass  # admin can deregister any agent
        else:
            raise HTTPException(403, {"error": "insufficient_scope", "message": "ADMIN scope required"})
    elif x_agent_secret:
        if not validate_agent_secret(agent_id, x_agent_secret):
            raise HTTPException(403, "Invalid agent secret")
    else:
        raise HTTPException(401, {"error": "missing_auth", "message": "X-API-Key or X-Agent-Secret required"})
    ok = deregister_agent(agent_id)
    if not ok:
        raise HTTPException(404, "Agent not found")
    return {"status": "revoked", "agent_id": agent_id}


# ── Code Review ────────────────────────────────────────────────────────────
@router.post("/review")
async def submit_review(
    body: CodeSubmission,
    x_api_key: str = Header(None),
):
    """Submit code for review. Requires valid API key + active agent."""
    _require_api_key(x_api_key)
    agent = get_agent(body.agent_id)
    if not agent:
        raise HTTPException(404, "Agent not registered — register first at POST /observer/register")
    if agent.status != AgentStatus.ACTIVE:
        raise HTTPException(403, f"Agent is {agent.status.value} — cannot submit code")

    engine = ReviewEngine()
    job = engine.submit(body)
    return {
        "status": "queued",
        "job_id": job.id,
        "agent_id": body.agent_id,
        "file_path": body.file_path,
        "submitted_at": job.submitted_at.isoformat(),
    }


@router.get("/review/{job_id}")
async def get_review_result(
    job_id: str,
    x_api_key: str = Header(None),
):
    """Get the result of a completed code review. Requires valid API key."""
    _require_api_key(x_api_key)
    engine = ReviewEngine()
    result = engine.get_result(job_id)
    if not result:
        raise HTTPException(404, "Result not found — job may still be processing")
    return result


@router.get("/reports")
async def get_reports(
    agent_id: Optional[str] = None,
    limit: int = 50,
    x_api_key: str = Header(None),
):
    """Get historical review reports. Requires valid API key."""
    _require_api_key(x_api_key)
    engine = ReviewEngine()
    reports = engine.get_reports(agent_id, limit)
    for r in reports:
        r.pop("issues_json", None)
        r.pop("recommendations_json", None)
    return {"reports": reports, "count": len(reports)}


# ── Reference DB ───────────────────────────────────────────────────────────
@router.get("/reference-stats")
async def reference_stats(x_api_key: str = Header(None)):
    """Get reference database statistics. Requires valid API key."""
    _require_api_key(x_api_key)
    store = ChromaStore()
    stats = store.get_stats()
    return stats


@router.post("/reference/index")
async def trigger_index(x_admin_secret: Optional[str] = Header(None), x_api_key: str = Header(None)):
    """Rebuild the reference DB (admin only via X-Admin-Secret or ADMIN-scoped API key)."""
    if x_admin_secret:
        if not _verify_admin(x_admin_secret):
            raise HTTPException(403, "Invalid admin secret")
    elif x_api_key:
        key = validate_key(x_api_key)
        if not key or KeyScope.ADMIN not in key.scopes:
            raise HTTPException(403, {"error": "insufficient_scope", "message": "ADMIN scope required"})
    else:
        raise HTTPException(401, {"error": "missing_auth", "message": "X-Admin-Secret or X-API-Key required"})
    result = build_index()
    return result


# ── Agent Alerts ────────────────────────────────────────────────────────────
@router.get("/agents/dormant")
async def check_dormant(
    threshold_hours: int = 24,
    x_api_key: str = Header(None),
):
    """Find agents that have missed their heartbeat. Requires valid API key."""
    _require_api_key(x_api_key)
    dormant = get_dormant_agents(threshold_hours)
    return {"dormant_agents": [{
        "id": a.id,
        "name": a.name,
        "last_heartbeat": a.last_heartbeat.isoformat() if a.last_heartbeat else None,
        "threshold_hours": threshold_hours,
    } for a in dormant], "count": len(dormant)}


@router.post("/agents/dormant/alert")
async def alert_dormant_agents(
    threshold_hours: int = 24,
    x_admin_secret: Optional[str] = Header(None),
    x_api_key: str = Header(None),
):
    """Alert on all dormant agents. Requires admin auth (X-Admin-Secret or ADMIN-scoped API key)."""
    if x_admin_secret:
        if not _verify_admin(x_admin_secret):
            raise HTTPException(403, "Invalid admin secret")
    elif x_api_key:
        key = validate_key(x_api_key)
        if not key or KeyScope.ADMIN not in key.scopes:
            raise HTTPException(403, {"error": "insufficient_scope", "message": "ADMIN scope required"})
    else:
        raise HTTPException(401, {"error": "missing_auth", "message": "X-Admin-Secret or X-API-Key required"})
    dormant = get_dormant_agents(threshold_hours)
    for a in dormant:
        create_alert(
            entry_id=0,
            alert_type=AlertType.AGENT_DORMANT,
            severity=AlertSeverity.MEDIUM,
            message=f"Agent '{a.name}' has not sent a heartbeat in {threshold_hours} hours",
        )
    return {"status": "alerts_created", "count": len(dormant), "agents": [a.id for a in dormant]}


# ── Agent Scores & Regression ─────────────────────────────────────────────
@router.get("/agents/{agent_id}/scores")
async def get_agent_scores(agent_id: str, x_api_key: str = Header(None)):
    """Get score trend for an agent. Requires valid API key."""
    _require_api_key(x_api_key)
    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(404, "Agent not found")
    trend = get_agent_score_trend(agent_id)
    avg = get_agent_avg_scores(agent_id)
    return {"agent_id": agent_id, "trend": trend, "averages": avg}


@router.get("/agents/{agent_id}/regression")
async def check_regression(
    agent_id: str,
    window: int = 10,
    threshold: float = 0.15,
    x_api_key: str = Header(None),
):
    """Check if agent has regressed. Requires valid API key."""
    _require_api_key(x_api_key)
    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(404, "Agent not found")
    result = detect_regression(agent_id, window=window, threshold=threshold)
    return {"agent_id": agent_id, "regression": result}


@router.get("/agents/leaderboard")
async def leaderboard(limit: int = 10, x_api_key: str = Header(None)):
    """Get agent leaderboard. Requires valid API key."""
    _require_api_key(x_api_key)
    board = get_agent_leaderboard(limit)
    return {"leaderboard": board}


@router.post("/agents/{agent_id}/commit")
async def record_agent_commit(
    agent_id: str,
    commit_hash: str,
    score: float,
    x_api_key: str = Header(None),
):
    """Record a commit and its quality score for an agent. Requires valid API key."""
    _require_api_key(x_api_key)
    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(404, "Agent not found")
    record_commit(agent_id, commit_hash, score)
    return {"status": "recorded", "agent_id": agent_id, "commit": commit_hash, "score": score}