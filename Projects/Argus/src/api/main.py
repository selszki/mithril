"""FastAPI main application for Argus Security Intelligence Platform."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Any

import aiomysql
from fastapi import FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from .api.models import (
    Alert,
    AlertChannel,
    AlertListResponse,
    AlertStatus,
    Enrichment,
    Finding,
    FindingCreate,
    FindingListResponse,
    FindingSeverity,
    HealthResponse,
    IngestPayload,
    IngestResponse,
    TestAlertRequest,
    TestAlertResponse,
)

logger = logging.getLogger(__name__)

_allowed_origins_raw = os.environ.get("ARGUS_ALLOWED_ORIGINS", "")
_allowed_origins = (
    [o.strip() for o in _allowed_origins_raw.split(",") if o.strip()]
    if _allowed_origins_raw
    else ["http://localhost:3000", "http://localhost:5173", "http://127.0.0.1:3000", "http://127.0.0.1:5173"]
)

# ---------------------------------------------------------------------------
# Database connection pool
# ---------------------------------------------------------------------------

_db_pool: aiomysql.Pool | None = None


async def get_db_pool() -> aiomysql.Pool:
    """Get or create the MySQL connection pool."""
    global _db_pool
    if _db_pool is None:
        _db_pool = await aiomysql.create_pool(
            host=os.environ.get("MYSQL_HOST", "localhost"),
            port=int(os.environ.get("MYSQL_PORT", "3306")),
            user=os.environ.get("MYSQL_USER", "argus"),
            password=os.environ.get("MYSQL_PASSWORD", ""),
            db=os.environ.get("MYSQL_DATABASE", "argus"),
            charset="utf8mb4",
            autocommit=True,
            minsize=2,
            maxsize=10,
        )
    return _db_pool


async def close_db_pool() -> None:
    """Close the database connection pool."""
    global _db_pool
    if _db_pool:
        _db_pool.close()
        await _db_pool.wait_closed()
        _db_pool = None


# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown)
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan — initialize and cleanup resources."""
    logger.info("Starting Argus API...")
    # Warm up DB pool
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
                await cur.fetchone()
        logger.info("Database connection verified")
    except Exception as e:
        logger.warning("Database connection not available at startup: %s", e)

    yield

    logger.info("Shutting down Argus API...")
    await close_db_pool()


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Argus Security Intelligence Platform",
    description="Parent platform for Mithril security products — threat monitoring, CVE feeds, and AI-powered alert enrichment.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Requested-With"],
    max_age=600,
)

# Lazily import and build the alerter
_alerter_instance = None


async def get_alerter():
    """Get or create the Alerter singleton."""
    global _alerter_instance
    if _alerter_instance is None:
        from .core.alerter import Alerter

        pool = await get_db_pool()
        _alerter_instance = Alerter(pool)
    return _alerter_instance


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check() -> HealthResponse:
    """Return service health status including component-level checks."""
    checks: dict[str, str] = {}
    overall = "healthy"

    # Check DB
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
                await cur.fetchone()
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {e}"
        overall = "degraded"

    # Check LiteLLM (optional)
    try:
        import httpx

        base_url = os.environ.get("LITELLM_BASE_URL", "http://localhost:4000")
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                f"{base_url}/health",
                json={"model": os.environ.get("LITELLM_MODEL", "claude-primary")},
            )
            if resp.status_code == 200:
                checks["litellm"] = "ok"
            else:
                checks["litellm"] = f"degraded (HTTP {resp.status_code})"
                overall = "degraded"
    except Exception as e:
        checks["litellm"] = f"unavailable: {e}"
        overall = "degraded"

    return HealthResponse(
        status=overall,
        timestamp=datetime.utcnow(),
        version="1.0.0",
        checks=checks,
    )


# ---------------------------------------------------------------------------
# Findings endpoints
# ---------------------------------------------------------------------------

@app.get("/findings", response_model=FindingListResponse, tags=["Findings"])
async def list_findings(
    severity: FindingSeverity | None = Query(None, description="Filter by severity level"),
    source: str | None = Query(None, description="Filter by source (NVD, GHSA, OSV, CISA_KEV, COMMUNITY)"),
    cvss_min: float | None = Query(None, ge=0.0, le=10.0, description="Minimum CVSS score"),
    date_from: datetime | None = Query(None, description="Findings created on or after this date"),
    date_to: datetime | None = Query(None, description="Findings created on or before this date"),
    limit: int = Query(50, ge=1, le=500, description="Number of results to return"),
    offset: int = Query(0, ge=0, description="Number of results to skip"),
) -> FindingListResponse:
    """
    List vulnerability findings with optional filtering.

    Supports filtering by severity, source, minimum CVSS score, and date range.
    Results are ordered by created_at descending (newest first).
    """
    pool = await get_db_pool()

    conditions = []
    params: list[Any] = []

    if severity:
        conditions.append("severity = %s")
        params.append(severity.value)

    if source:
        conditions.append("source = %s")
        params.append(source.upper())

    if cvss_min is not None:
        conditions.append("cvss_score >= %s")
        params.append(cvss_min)

    if date_from:
        conditions.append("created_at >= %s")
        params.append(date_from)

    if date_to:
        conditions.append("created_at <= %s")
        params.append(date_to)

    where_clause = " AND ".join(conditions) if conditions else "1=1"

    async with pool.acquire() as conn:
        async with conn.cursor(aiomysql.DictCursor) as cur:
            # Count total
            count_sql = f"SELECT COUNT(*) as total FROM findings WHERE {where_clause}"
            await cur.execute(count_sql, params)
            row = await cur.fetchone()
            total = int(row["total"]) if row else 0

            # Fetch page
            sql = f"""
                SELECT id, cve_id, title, severity, cvss_score, cvss_vector, cwe_id,
                       description, source, references, tags, created_at, enriched_at,
                       enrichment_data, enrichment_attempts
                FROM findings
                WHERE {where_clause}
                ORDER BY created_at DESC
                LIMIT %s OFFSET %s
            """
            await cur.execute(sql, params + [limit, offset])
            rows = await cur.fetchall()

    findings = []
    for row in rows:
        enrichment_data = row.get("enrichment_data")
        enrichment: Enrichment | None = None
        if enrichment_data:
            if isinstance(enrichment_data, str):
                enrichment_data = json.loads(enrichment_data)
            enrichment = Enrichment(**enrichment_data)

        references = row.get("references")
        if isinstance(references, str):
            references = json.loads(references) if references else []
        elif references is None:
            references = []

        tags = row.get("tags")
        if isinstance(tags, str):
            tags = json.loads(tags) if tags else []
        elif tags is None:
            tags = []

        finding = Finding(
            id=row["id"],
            cve_id=row["cve_id"],
            title=row["title"],
            severity=FindingSeverity(row["severity"]),
            cvss_score=float(row["cvss_score"]) if row["cvss_score"] is not None else None,
            cvss_vector=row["cvss_vector"],
            cwe_id=row["cwe_id"],
            description=row["description"],
            source=row["source"],
            references=references,
            tags=tags,
            created_at=row["created_at"],
            enriched_at=row["enriched_at"],
            enrichment=enrichment,
        )
        findings.append(finding)

    return FindingListResponse(
        findings=findings,
        total=total,
        limit=limit,
        offset=offset,
    )


@app.get("/findings/{cve_id}", response_model=Finding, tags=["Findings"])
async def get_finding(
    cve_id: str,
    enrich: bool = Query(False, description="Trigger enrichment if not already enriched"),
) -> Finding:
    """
    Get a single finding by CVE ID.

    If the finding is not yet enriched and enrich=true, triggers async enrichment
    via LiteLLM. Returns the enriched finding on next call.
    """
    pool = await get_db_pool()

    async with pool.acquire() as conn:
        async with conn.cursor(aiomysql.DictCursor) as cur:
            sql = """
                SELECT id, cve_id, title, severity, cvss_score, cvss_vector, cwe_id,
                       description, source, references, tags, created_at, enriched_at,
                       enrichment_data, enrichment_attempts
                FROM findings WHERE cve_id = %s
            """
            await cur.execute(sql, (cve_id.upper(),))
            row = await cur.fetchone()

    if not row:
        raise HTTPException(status_code=404, detail=f"Finding {cve_id} not found")

    references = row.get("references")
    if isinstance(references, str):
        references = json.loads(references) if references else []
    elif references is None:
        references = []

    tags = row.get("tags")
    if isinstance(tags, str):
        tags = json.loads(tags) if tags else []
    elif tags is None:
        tags = []

    enrichment_data = row.get("enrichment_data")
    enrichment: Enrichment | None = None
    if enrichment_data:
        if isinstance(enrichment_data, str):
            enrichment_data = json.loads(enrichment_data)
        enrichment = Enrichment(**enrichment_data)

    finding = Finding(
        id=row["id"],
        cve_id=row["cve_id"],
        title=row["title"],
        severity=FindingSeverity(row["severity"]),
        cvss_score=float(row["cvss_score"]) if row["cvss_score"] is not None else None,
        cvss_vector=row["cvss_vector"],
        cwe_id=row["cwe_id"],
        description=row["description"],
        source=row["source"],
        references=references,
        tags=tags,
        created_at=row["created_at"],
        enriched_at=row["enriched_at"],
        enrichment=enrichment,
    )

    # Trigger enrichment if requested and not yet enriched
    if enrich and not row["enriched_at"]:
        asyncio.create_task(_enrich_finding_background(finding))

    return finding


async def _enrich_finding_background(finding: Finding) -> None:
    """Background task to enrich a finding."""
    try:
        from .services.enricher import get_enricher

        enricher = get_enricher()
        result = await enricher.enrich(finding)

        pool = await get_db_pool()
        import json as json_mod

        enrichment_dict = {
            "expanded_description": result.expanded_description,
            "affected_products": result.affected_products,
            "detection_rules": result.detection_rules,
            "remediation": result.remediation,
            "enrichment_model": result.enrichment_model,
            "enrichment_error": result.enrichment_error,
            "enrichment_attempts": result.enrichment_attempts,
        }

        async with pool.acquire() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE findings
                    SET enriched_at = NOW(),
                        enrichment_data = %s,
                        enrichment_attempts = %s
                    WHERE id = %s
                    """,
                    (json_mod.dumps(enrichment_dict), result.enrichment_attempts, finding.id),
                )
                await conn.commit()

        logger.info("Background enrichment completed for %s", finding.cve_id)
    except Exception as e:
        logger.error("Background enrichment failed for %s: %s", finding.cve_id, e)


# ---------------------------------------------------------------------------
# Ingest endpoint (for n8n pipelines)
# ---------------------------------------------------------------------------

@app.post("/findings/ingest", response_model=IngestResponse, tags=["Findings"])
async def ingest_findings(payload: IngestPayload) -> IngestResponse:
    """
    Bulk ingest findings from n8n pipelines.

    Skips duplicates (by CVE ID). Returns counts of ingested vs skipped.
    """
    pool = await get_db_pool()
    ingested = 0
    skipped = 0
    errors: list[str] = []

    for finding_create in payload.findings:
        try:
            finding_dict = finding_create.model_dump()
            # Serialize JSON fields
            references_json = json.dumps(finding_dict.pop("references", []))
            tags_json = json.dumps(finding_dict.pop("tags", []))

            async with pool.acquire() as conn:
                async with conn.cursor() as cur:
                    # Check for existing
                    cve_id = finding_dict["cve_id"]
                    await cur.execute(
                        "SELECT id FROM findings WHERE cve_id = %s",
                        (cve_id,),
                    )
                    existing = await cur.fetchone()

                    if existing:
                        skipped += 1
                        continue

                    # Insert new finding
                    fields = list(finding_dict.keys()) + ["references", "tags"]
                    values = list(finding_dict.values()) + [references_json, tags_json]
                    placeholders = ", ".join(["%s"] * len(fields))
                    cols = ", ".join(fields)

                    sql = f"""
                        INSERT INTO findings ({cols})
                        VALUES ({placeholders})
                    """
                    await cur.execute(sql, values)
                    ingested += 1

        except Exception as e:
            errors.append(f"{finding_create.cve_id}: {e}")
            logger.error("Ingest error for %s: %s", finding_create.cve_id, e)

    return IngestResponse(
        ingested=ingested,
        skipped=skipped,
        errors=errors,
    )


# ---------------------------------------------------------------------------
# Alerts endpoints
# ---------------------------------------------------------------------------

@app.get("/alerts", response_model=AlertListResponse, tags=["Alerts"])
async def list_alerts(
    status: AlertStatus | None = Query(None, description="Filter by alert status"),
    channel: AlertChannel | None = Query(None, description="Filter by channel"),
    finding_id: str | None = Query(None, description="Filter by finding ID"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> AlertListResponse:
    """List alert history with optional filtering."""
    pool = await get_db_pool()

    conditions = []
    params: list[Any] = []

    if status:
        conditions.append("a.status = %s")
        params.append(status.value)

    if channel:
        conditions.append("a.channel = %s")
        params.append(channel.value)

    if finding_id:
        conditions.append("a.finding_id = %s")
        params.append(finding_id)

    where_clause = " AND ".join(conditions) if conditions else "1=1"

    async with pool.acquire() as conn:
        async with conn.cursor(aiomysql.DictCursor) as cur:
            count_sql = f"SELECT COUNT(*) as total FROM alerts a WHERE {where_clause}"
            await cur.execute(count_sql, params)
            row = await cur.fetchone()
            total = int(row["total"]) if row else 0

            sql = f"""
                SELECT a.id, a.finding_id, a.channel, a.status, a.error, a.sent_at, a.created_at
                FROM alerts a
                WHERE {where_clause}
                ORDER BY a.created_at DESC
                LIMIT %s OFFSET %s
            """
            await cur.execute(sql, params + [limit, offset])
            rows = await cur.fetchall()

    alerts = [
        Alert(
            id=row["id"],
            finding_id=row["finding_id"],
            channel=AlertChannel(row["channel"]),
            status=AlertStatus(row["status"]),
            error=row["error"],
            sent_at=row["sent_at"],
            created_at=row["created_at"],
        )
        for row in rows
    ]

    return AlertListResponse(alerts=alerts, total=total)


@app.post("/alerts/test", response_model=TestAlertResponse, tags=["Alerts"])
async def send_test_alert(request: TestAlertRequest) -> TestAlertResponse:
    """Send a test alert through the specified channel."""
    alerter = await get_alerter()

    success, error = await alerter.send_test_alert(request.channel, request.test_message)

    if success:
        return TestAlertResponse(status="sent", alert_id="test-alert", error=None)
    else:
        return TestAlertResponse(status="failed", alert_id="test-alert", error=error)


# ---------------------------------------------------------------------------
# Run with uvicorn
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "src.api.main:app",
        host="0.0.0.0",
        port=8765,
        reload=False,
        log_level="info",
    )
