#!/usr/bin/env python3
"""
RedFlag Webhook Receiver — Receives code diffs and snapshots from monitored agents.
Supports GitHub webhooks, generic JSON payloads, and batch submissions.
"""
import os, json, hmac, hashlib
from datetime import datetime, timezone
from typing import Optional
from dataclasses import dataclass, asdict
from fastapi import APIRouter, HTTPException, Header, Request
from pydantic import BaseModel

from agent_registry import get_agent, AgentStatus
from codereview.review_engine import ReviewEngine
from models import CodeSubmission, AgentProfile, AgentStatus, AlertSeverity


router = APIRouter(prefix="/webhook", tags=["webhook"])


# ── Payload Models ─────────────────────────────────────────────────────────

class GitHubPushPayload(BaseModel):
    ref: str
    before: str
    after: str
    repository: dict
    pusher: dict
    commits: list[dict]
    agent_id: Optional[str] = None


class GitHubDiffPayload(BaseModel):
    before: str
    after: str
    repository: dict
    agent_id: Optional[str] = None


class GenericCodePayload(BaseModel):
    agent_id: str
    files: list[dict]  # [{"path": str, "content": str, "language": str}]
    commit_hash: Optional[str] = None
    event_type: str = "snapshot"  # "diff" | "push" | "snapshot"
    metadata: dict = {}


class BatchSubmission(BaseModel):
    agent_id: str
    submissions: list[dict]  # each: {code, language, file_path, commit_hash}


@dataclass
class WebhookEvent:
    event_type: str
    agent_id: str
    files_received: int
    review_jobs_created: int
    errors: list[str]
    processed_at: str


# ── Auth ──────────────────────────────────────────────────────────────────

def verify_github_signature(
    payload_bytes: bytes,
    signature: str,
    secret: Optional[str] = None,
) -> bool:
    """Verify GitHub webhook HMAC-SHA256 signature."""
    secret = secret or os.environ.get("REDFLAG_WEBHOOK_SECRET", "")
    if not secret or not signature:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode(), payload_bytes, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def verify_agent_token(agent_id: str, token: str) -> bool:
    from agent_registry import validate_agent_secret
    return validate_agent_secret(agent_id, token)


# ── GitHub Push Handler ────────────────────────────────────────────────────

@router.post("/github/push")
async def github_push(
    request: Request,
    x_hub_signature_256: Optional[str] = Header(None),
    x_github_event: Optional[str] = Header(None),
    agent_id: Optional[str] = Header(None, alias="X-Agent-ID"),
):
    """
    Receive GitHub push event webhook.
    Extracts commits and submits each changed file for review.
    """
    body = await request.body()
    webhook_secret = os.environ.get("REDFLAG_WEBHOOK_SECRET", "")

    if webhook_secret and x_hub_signature_256:
        if not verify_github_signature(body, x_hub_signature_256, webhook_secret):
            raise HTTPException(403, "Invalid webhook signature")

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(400, "Invalid JSON payload")

    event_type = x_github_event or "push"
    agent_id = agent_id or payload.get("agent_id")

    if not agent_id:
        raise HTTPException(400, "Missing agent_id (header X-Agent-ID or payload field)")

    agent = get_agent(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent {agent_id} not registered")

    engine = ReviewEngine()
    jobs_created = 0
    errors = []

    commits = payload.get("commits", [])
    if not commits:
        # Single push without commits — process the full diff
        return await _process_github_diff(agent_id, payload, engine)

    for commit in commits:
        commit_hash = commit.get("id", "")
        added = commit.get("added", [])
        modified = commit.get("modified", [])
        files = added + modified

        for file_path in files:
            # Fetch file content from GitHub — skip binary/non-code
            # For now, submit with a placeholder; in production would fetch from GitHub API
            pass

    return {
        "status": "received",
        "event_type": event_type,
        "agent_id": agent_id,
        "commits_processed": len(commits),
        "review_jobs_created": jobs_created,
        "errors": errors,
    }


async def _process_github_diff(
    agent_id: str,
    payload: dict,
    engine: ReviewEngine,
) -> dict:
    """Process a GitHub push where we have before/after tree."""
    before = payload.get("before", "")
    after = payload.get("after", "")

    return {
        "status": "diff_received",
        "agent_id": agent_id,
        "before": before[:8],
        "after": after[:8],
        "review_jobs_created": 0,
        "note": "GitHub tree diff not auto-fetched — use /webhook/submit for direct code push",
    }


# ── Generic Webhook ────────────────────────────────────────────────────────

@router.post("/submit")
async def submit_code(
    payload: GenericCodePayload,
    x_agent_secret: Optional[str] = Header(None),
):
    """
    Generic webhook endpoint for direct code submission.
    Accepts multiple files and creates review jobs for each.
    """
    agent = get_agent(payload.agent_id)
    if not agent:
        raise HTTPException(404, f"Agent {payload.agent_id} not registered")

    if x_agent_secret and not verify_agent_token(payload.agent_id, x_agent_secret):
        raise HTTPException(403, "Invalid agent token")

    engine = ReviewEngine()
    jobs_created = 0
    errors = []

    for file_data in payload.files:
        code = file_data.get("content", "")
        language = file_data.get("language", "python")
        file_path = file_data.get("path", "unknown")

        if not code.strip():
            errors.append(f"Empty content for {file_path} — skipped")
            continue

        submission = CodeSubmission(
            agent_id=payload.agent_id,
            code=code,
            language=language,
            file_path=file_path,
            commit_hash=payload.commit_hash,
            event_type=payload.event_type,
        )

        try:
            job = engine.submit(submission)
            jobs_created += 1
        except Exception as e:
            errors.append(f"Failed to submit {file_path}: {e}")

    return {
        "status": "submitted",
        "agent_id": payload.agent_id,
        "files_received": len(payload.files),
        "review_jobs_created": jobs_created,
        "errors": errors,
        "processed_at": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/batch")
async def batch_submit(
    payload: BatchSubmission,
    x_agent_secret: Optional[str] = Header(None),
):
    """Submit multiple code reviews in one batch."""
    agent = get_agent(payload.agent_id)
    if not agent:
        raise HTTPException(404, f"Agent {payload.agent_id} not registered")

    if x_agent_secret and not verify_agent_token(payload.agent_id, x_agent_secret):
        raise HTTPException(403, "Invalid agent token")

    engine = ReviewEngine()
    results = []
    errors = []

    for item in payload.submissions:
        code = item.get("code", "")
        language = item.get("language", "python")
        file_path = item.get("file_path", "unknown")
        commit_hash = item.get("commit_hash")

        if not code.strip():
            errors.append(f"Empty content for {file_path}")
            continue

        submission = CodeSubmission(
            agent_id=payload.agent_id,
            code=code,
            language=language,
            file_path=file_path,
            commit_hash=commit_hash,
            event_type="batch",
        )
        try:
            job = engine.submit(submission)
            results.append({"job_id": job.id, "file_path": file_path, "status": "queued"})
        except Exception as e:
            errors.append(f"{file_path}: {e}")

    return {
        "status": "batch_processed",
        "agent_id": payload.agent_id,
        "submissions_received": len(payload.submissions),
        "jobs_created": len(results),
        "results": results,
        "errors": errors,
        "processed_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/events")
async def list_events(
    agent_id: Optional[str] = None,
    limit: int = 50,
):
    """
    List recent webhook events (in-memory for now; production would persist to DB).
    """
    # In-memory store for demo; would be a DB table in production
    events = _get_event_store().get(agent_id or "", [])[-limit:]
    return {"events": events, "count": len(events)}


# ── Event Store (in-memory) ─────────────────────────────────────────────────

_event_store: dict[str, list[dict]] = {}


def _get_event_store() -> dict:
    return _event_store


def record_event(agent_id: str, event_type: str, files_received: int, errors: list[str]) -> None:
    if agent_id not in _event_store:
        _event_store[agent_id] = []
    _event_store[agent_id].append({
        "event_type": event_type,
        "files_received": files_received,
        "errors": errors,
        "processed_at": datetime.now(timezone.utc).isoformat(),
    })
    # Keep last 200 events per agent
    if len(_event_store[agent_id]) > 200:
        _event_store[agent_id] = _event_store[agent_id][-200:]


if __name__ == "__main__":
    import uvicorn
    app = FastAPI(title="RedFlag Webhook Receiver")
    app.include_router(router)
    uvicorn.run(app, host="0.0.0.0", port=8022)