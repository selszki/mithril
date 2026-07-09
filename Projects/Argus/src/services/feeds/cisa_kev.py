"""CISA Known Exploited Vulnerabilities (KEV) feed connector for Argus.

Consumes the official CISA KEV catalog JSON feed.
Updated weekly by CISA every Tuesday.
Free, no auth required.
Feed URL: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any

import httpx

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://cxcloud.s CISA.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Note: CISA sometimes serves this from a different URL. The canonical is the one above.
# Fallback URL:
CISA_KEV_FALLBACK_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class CISAKEVClient:
    """
    Client for the CISA KEV (Known Exploited Vulnerabilities) catalog.

    Downloads the full catalog JSON and maps it to Argus Finding records.
    CISA KEV only contains vulnerabilities that are KNOWN to be exploited in the wild —
    these are high priority by definition.
    """

    def __init__(self, feed_url: str | None = None):
        self.feed_url = feed_url or CISA_KEV_FALLBACK_URL
        self._catalog: list[dict] | None = None
        self._last_fetched: datetime | None = None

    async def fetch_catalog(self, force: bool = False) -> list[dict]:
        """
        Fetch the full KEV catalog.

        Args:
            force: Re-fetch even if cached. CISA updates weekly, so caching for 1 hour is safe.
        """
        if not force and self._catalog and self._last_fetched:
            # Cache for 1 hour
            age = (datetime.utcnow() - self._last_fetched).total_seconds()
            if age < 3600:
                return self._catalog

        async with httpx.AsyncClient(timeout=60.0) as client:
            response = await client.get(self.feed_url)

            if response.status_code == 404:
                # Try fallback URL
                response = await client.get(CISA_KEV_FALLBACK_URL)

            if response.status_code != 200:
                raise CISAAPIError(f"CISA KEV feed returned {response.status_code}")

            data = response.json()
            self._catalog = data.get("vulnerabilities", [])
            self._last_fetched = datetime.utcnow()

            logger.info("CISA KEV feed: fetched %d vulnerabilities", len(self._catalog))
            return self._catalog

    async def fetch_all(self) -> list[dict]:
        """Fetch all KEV records as Argus Finding dicts."""
        catalog = await self.fetch_catalog()
        findings = []

        for entry in catalog:
            parsed = _parse_kev_entry(entry)
            if parsed:
                findings.append(parsed)

        logger.info("CISA KEV feed: parsed %d findings", len(findings))
        return findings

    async def fetch_by_date_range(
        self,
        date_from: datetime,
        date_to: datetime | None = None,
    ) -> list[dict]:
        """
        Fetch KEV entries added between date_from and date_to.

        CISA KEV has a 'dateAdded' field for this.
        """
        catalog = await self.fetch_catalog()
        date_to = date_to or datetime.utcnow()
        findings = []

        for entry in catalog:
            date_added_str = entry.get("dateAdded", "")
            try:
                date_added = datetime.strptime(date_added_str, "%Y-%m-%d")
            except ValueError:
                continue

            if date_from <= date_added <= date_to:
                parsed = _parse_kev_entry(entry)
                if parsed:
                    findings.append(parsed)

        return findings


def _parse_kev_entry(entry: dict) -> dict | None:
    """Parse a CISA KEV entry into an Argus Finding dict."""
    cve_id = entry.get("cveID", "")
    if not cve_id:
        return None

    # KEV entries are always HIGH or CRITICAL by nature (known exploited)
    severity = entry.get("severity", "").upper()
    if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        severity = "HIGH"  # KEV default to HIGH

    # Map CVSS score if available
    cvss_score = entry.get("cvssScore")
    if cvss_score:
        try:
            cvss_score = float(cvss_score)
        except (TypeError, ValueError):
            cvss_score = None

    return {
        "cve_id": cve_id,
        "title": entry.get("vulnerabilityName", cve_id),
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": entry.get("cvssVectorString"),
        "cwe_id": entry.get("cweID"),
        "description": entry.get("shortDescription", ""),
        "source": "CISA_KEV",
        "references": _build_kev_references(entry),
        "tags": [
            entry.get("product", "")[:100],
            entry.get("vendor", "")[:100],
            f"KEV added: {entry.get('dateAdded', 'unknown')}",
            f"Due date: {entry.get('dueDate', 'unknown')}",
        ],
    }


def _build_kev_references(entry: dict) -> list[str]:
    """Build reference URLs from KEV entry."""
    refs = []
    if entry.get("vendorAdvisoryURL"):
        refs.append(entry["vendorAdvisoryURL"])
    if entry.get("exploitURL"):
        refs.append(entry["exploitURL"])
    # CISA KEV doesn't include NVD links by default, but we can construct one
    cve_id = entry.get("cveID", "")
    if cve_id:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{cve_id}")
    return refs[:10]


class CISAKEVFeed:
    """High-level feed interface for CISA KEV."""

    def __init__(self, client: CISAKEVClient | None = None):
        self.client = client or CISAKEVClient()

    async def fetch_all(self) -> list[dict]:
        """Fetch all KEV vulnerabilities."""
        return await self.client.fetch_all()

    async def fetch_recent(self, days_back: int = 30) -> list[dict]:
        """
        Fetch KEV entries added in the last N days.

        CISA updates weekly, so days_back should be >= 7.
        """
        from datetime import timedelta

        date_from = datetime.utcnow() - timedelta(days=days_back)
        return await self.client.fetch_by_date_range(date_from)


class CISAAPIError(Exception):
    """Raised when CISA KEV API returns an error."""
