"""NVD CVE API v2 feed connector for Argus.

Fetches CVE records from the National Vulnerability Database (NVD) API v2.
Docs: https://nvd.nist.gov/developers/vulnerabilities

Rate limit: 1 request per 6 seconds (NVD requirement). You must agree to the
NVD API terms of service before using this connector.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime
from typing import Any

import httpx

from .nvd_models import NVDCVEResponse, NVDCVEItem, NVDMetrics

logger = logging.getLogger(__name__)

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RATE_LIMIT_SECONDS = 6  # NVD requires 1 request per 6 seconds


class NVDClient:
    """
    Client for the NVD CVE API v2.

    Supports fetching CVEs by:
    - Date range (pubStartDate/pubEndDate — publication date)
    - Last modification date range (lastModStartDate/lastModEndDate)

    Requires NVD_API_KEY environment variable (free from https://nvd.nist.gov/developers/request-an-api-key).
    Without an API key, you get reduced rate limits.
    """

    def __init__(
        self,
        api_key: str | None = None,
        rate_limit_seconds: float = NVD_RATE_LIMIT_SECONDS,
    ):
        self.api_key = api_key or os.environ.get("NVD_API_KEY", "")
        self.rate_limit = rate_limit_seconds
        self._last_request_time = 0.0
        self._lock = asyncio.Lock()

    async def fetch_by_date_range(
        self,
        start_date: datetime,
        end_date: datetime | None = None,
    ) -> list[dict]:
        """
        Fetch all CVEs published between start_date and end_date.

        Args:
            start_date: Publication date lower bound (inclusive)
            end_date: Publication date upper bound (inclusive). Defaults to now.

        Yields:
            CVE records as dicts compatible with Argus Finding model.
        """
        end_date = end_date or datetime.utcnow()

        params = {
            "pubStartDate": _format_nvd_datetime(start_date),
            "pubEndDate": _format_nvd_datetime(end_date),
        }

        results_per_page = 100
        start_index = 0
        total_results = None

        while True:
            await self._wait_for_rate_limit()

            page_params = {**params, "startIndex": start_index, "resultsPerPage": results_per_page}
            headers = {"apiKey": self.api_key} if self.api_key else {}

            async with httpx.AsyncClient(timeout=60.0) as client:
                response = await client.get(NVD_API_BASE, params=page_params, headers=headers)

                if response.status_code == 403:
                    raise NVDAuthError("Invalid or missing NVD_API_KEY")
                if response.status_code == 429:
                    logger.warning("NVD rate limit hit, backing off 30s")
                    await asyncio.sleep(30)
                    continue
                if response.status_code != 200:
                    raise NVDAPIError(f"NVD API returned {response.status_code}: {response.text[:200]}")

            data = response.json()
            if total_results is None:
                total_results = data.get("totalResults", 0)
                logger.info("NVD date range query: expecting %d total CVEs", total_results)

            items = data.get("vulnerabilities", [])
            for item in items:
                yield _parse_nvd_item(item)

            if total_results is not None and start_index + len(items) >= total_results:
                break

            start_index += results_per_page

    async def fetch_cve_by_id(self, cve_id: str) -> dict | None:
        """Fetch a single CVE by its ID."""
        await self._wait_for_rate_limit()

        params = {"cveId": cve_id}
        headers = {"apiKey": self.api_key} if self.api_key else {}

        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(NVD_API_BASE, params=params, headers=headers)

            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise NVDAPIError(f"NVD API returned {response.status_code}")

        data = response.json()
        items = data.get("vulnerabilities", [])
        if not items:
            return None

        return _parse_nvd_item(items[0])

    async def _wait_for_rate_limit(self) -> None:
        """Enforce rate limiting before each request."""
        async with self._lock:
            elapsed = time.monotonic() - self._last_request_time
            if elapsed < self.rate_limit:
                await asyncio.sleep(self.rate_limit - elapsed)
            self._last_request_time = time.monotonic()


def _format_nvd_datetime(dt: datetime) -> str:
    """Format datetime for NVD API (ISO 8601 with 'Z' suffix)."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_cvss_score(metrics: NVDMetrics | None) -> float | None:
    """Extract CVSS score from NVD metrics object."""
    if not metrics:
        return None
    # Prefer CVSS 3.1, fall back to 3.0, then CVSS 2.0
    for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = getattr(metrics, version, None)
        if metric_list:
            entry = metric_list[0]
            return float(entry.get("cvssData", {}).get("baseScore", 0))
    return None


def _parse_cvss_vector(metrics: NVDMetrics | None) -> str | None:
    """Extract CVSS vector string from NVD metrics."""
    if not metrics:
        return None
    for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = getattr(metrics, version, None)
        if metric_list:
            return metric_list[0].get("cvssData", {}).get("vectorString")
    return None


def _parse_severity(metrics: NVDMetrics | None) -> str:
    """Derive severity string from NVD metrics."""
    score = _parse_cvss_score(metrics)
    if score is None:
        return "INFO"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _parse_nvd_item(item: dict) -> dict:
    """Parse an NVD CVE item into an Argus Finding dict."""
    cve = item.get("cve", {})
    cve_id = cve.get("id", "")

    # Get description (prefer English)
    descriptions = cve.get("descriptions", [])
    description = None
    for desc in descriptions:
        if desc.get("lang") == "en":
            description = desc.get("value")
            break
    if not description:
        description = descriptions[0].get("value") if descriptions else None

    # Get metrics
    metrics_data = cve.get("metrics")
    metrics = None
    if metrics_data:
        # Reconstruct a minimal metrics-like object
        metrics = NVDMetrics(
            **{k: v for k, v in metrics_data.items()}
        )

    # Get references
    references = [
        {"url": ref["url"]}
        for ref in cve.get("references", [])
        if ref.get("url")
    ][:10]  # Limit to 10

    # Get CWE
    weaknesses = cve.get("weaknesses", [])
    cwe_id = None
    for weakness in weaknesses:
        for desc in weakness.get("description", []):
            if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                cwe_id = desc["value"]
                break
        if cwe_id:
            break

    # Get affected configurations
    configurations = cve.get("configurations", [])
    tags = []
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable"):
                    tags.append(match.get("criteria", "")[:100])

    return {
        "cve_id": cve_id,
        "title": f"{cve_id}: {description[:100] if description else 'No title'}..." if description else cve_id,
        "severity": _parse_severity(metrics),
        "cvss_score": _parse_cvss_score(metrics),
        "cvss_vector": _parse_cvss_vector(metrics),
        "cwe_id": cwe_id,
        "description": description,
        "source": "NVD",
        "references": [r["url"] for r in references],
        "tags": tags[:20],  # Limit tags
    }


class NVDFeed:
    """High-level feed interface for NVD."""

    def __init__(self, client: NVDClient | None = None):
        self.client = client or NVDClient()

    async def fetch_recent(self, days_back: int = 7) -> list[dict]:
        """
        Fetch CVEs published in the last N days.

        Args:
            days_back: Number of days to look back. Default 7.
        """
        from datetime import timedelta

        end = datetime.utcnow()
        start = end - timedelta(days=days_back)

        findings = []
        async for item in self.client.fetch_by_date_range(start, end):
            findings.append(item)

        logger.info("NVD feed: fetched %d CVEs from last %d days", len(findings), days_back)
        return findings


class NVDAPIError(Exception):
    """Raised when NVD API returns an error."""


class NVDAuthError(NVDAPIError):
    """Raised when NVD API key is invalid or missing."""
