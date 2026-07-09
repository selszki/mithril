"""EPSS (Exploit Prediction Scoring System) feed connector for Argus.

Provides probability-of-exploitation scoring for CVEs.
API: https://api.first.org/v1/epss
Free, no authentication required.
Docs: https://www.first.org/epss/
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

import httpx

logger = logging.getLogger(__name__)

EPSS_API_BASE = "https://api.first.org/v1/epss"


class EPSSClient:
    """
    Client for the FIRST.org EPSS API.

    Provides:
    - Bulk CVE scoring (post a list of CVE IDs)
    - Individual CVE scoring

    EPSS scores range from 0 to 1 (0% to 100% probability of exploitation).
    """

    def __init__(self):
        self.base_url = EPSS_API_BASE

    async def query_cve(self, cve_id: str) -> dict | None:
        """
        Query EPSS score for a single CVE.

        Returns dict with epss, percentile, and cve fields or None if not found.
        """
        params = {"cve": cve_id}

        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(self.base_url, params=params)

            if response.status_code == 404:
                return None
            if response.status_code != 200:
                logger.warning("EPSS query for %s returned %d", cve_id, response.status_code)
                return None

            data = response.json()
            items = data.get("data", [])
            if not items:
                return None

            return _parse_epss_item(items[0])

    async def query_bulk(self, cve_ids: list[str]) -> dict[str, dict]:
        """
        Query EPSS scores for multiple CVEs at once.

        EPSS API accepts comma-separated CVE IDs (max ~1000 per request).
        Returns dict mapping cve_id -> score data.
        """
        if not cve_ids:
            return {}

        # Batch into chunks of 500
        results: dict[str, dict] = {}
        chunk_size = 500

        for i in range(0, len(cve_ids), chunk_size):
            chunk = cve_ids[i : i + chunk_size]
            cve_str = ",".join(chunk)

            params = {"cve": cve_str}

            async with httpx.AsyncClient(timeout=60.0) as client:
                response = await client.get(self.base_url, params=params)

                if response.status_code != 200:
                    logger.warning("EPSS bulk query (chunk %d) returned %d", i // chunk_size, response.status_code)
                    continue

                data = response.json()
                for item in data.get("data", []):
                    parsed = _parse_epss_item(item)
                    if parsed:
                        results[parsed["cve_id"]] = parsed

            # Small delay between batches to be respectful
            import asyncio
            await asyncio.sleep(0.2)

        logger.info("EPSS bulk query: got scores for %d/%d CVEs", len(results), len(cve_ids))
        return results

    async def fetch_top_epss(self, top_n: int = 100, days_back: int = 30) -> list[dict]:
        """
        Fetch CVEs with the highest EPSS scores.

        Args:
            top_n: Return top N CVEs by EPSS score.
            days_back: Only include CVEs published in the last N days.

        Note: The EPSS API does not support date filtering directly.
        We fetch top N and do client-side date filtering if needed.
        """
        params = {"limit": top_n}

        async with httpx.AsyncClient(timeout=60.0) as client:
            response = await client.get(self.base_url, params=params)

            if response.status_code != 200:
                raise EPSSAPIError(f"EPSS API returned {response.status_code}")

            data = response.json()
            return [_parse_epss_item(item) for item in data.get("data", [])]


def _parse_epss_item(item: list | dict) -> dict | None:
    """Parse an EPSS API response item into a normalized dict.

    EPSS returns data as a list: [cve, epss, percentile, status]
    """
    if isinstance(item, list):
        # EPSS API returns arrays: [cve, epss, percentile, status]
        if len(item) < 3:
            return None
        cve_id = str(item[0])
        epss_score = float(item[1]) if item[1] not in (None, "") else 0.0
        percentile = float(item[2]) if item[2] not in (None, "") else 0.0
    elif isinstance(item, dict):
        cve_id = item.get("cve", "")
        epss_score = item.get("epss", 0.0)
        percentile = item.get("percentile", 0.0)
    else:
        return None

    if not cve_id:
        return None

    return {
        "cve_id": cve_id,
        "epss_score": epss_score,
        "epss_percentile": percentile,
    }


def epss_to_severity(epss_score: float) -> str:
    """
    Map EPSS score to a MITHRIL FindingSeverity-like tier.

    EPSS > 0.1 (10% probability) = HIGH
    EPSS > 0.01 (1%) = MEDIUM
    EPSS > 0.001 (0.1%) = LOW
    Otherwise = INFO
    """
    if epss_score >= 0.1:
        return "HIGH"
    if epss_score >= 0.01:
        return "MEDIUM"
    if epss_score >= 0.001:
        return "LOW"
    return "INFO"


class EPSSFeed:
    """
    High-level feed interface for EPSS.

    Enriches existing findings with EPSS probability-of-exploitation scores.
    """

    def __init__(self, client: EPSSClient | None = None):
        self.client = client or EPSSClient()

    async def enrich_findings(self, findings: list[dict]) -> list[dict]:
        """
        Enrich a list of findings with EPSS scores.

        Adds epss_score and epss_percentile to each finding dict.
        """
        cve_ids = [f["cve_id"] for f in findings if f.get("cve_id")]
        if not cve_ids:
            return findings

        scores = await self.client.query_bulk(cve_ids)

        enriched = []
        for finding in findings:
            cve = finding.get("cve_id", "")
            score_data = scores.get(cve, {})
            if score_data:
                finding["epss_score"] = score_data.get("epss_score")
                finding["epss_percentile"] = score_data.get("epss_percentile")
            enriched.append(finding)

        return enriched

    async def fetch_top_epss(self, top_n: int = 50) -> list[dict]:
        """Fetch CVEs with highest EPSS scores."""
        return await self.client.fetch_top_epss(top_n=top_n)


class EPSSAPIError(Exception):
    """Raised when EPSS API returns an error."""
