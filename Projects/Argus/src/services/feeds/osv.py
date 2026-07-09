"""OSV.dev API feed connector for Argus.

Docs: https://osv.dev/docs/
Free, no authentication required.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any

import httpx

logger = logging.getLogger(__name__)

OSV_API_BASE = "https://api.osv.dev/v1"


class OSVClient:
    """
    Client for the OSV.dev REST API.

    Supports:
    - Query by CVE ID (via /v1/query)
    - Query by package (ecosystem + name)
    - List recently updated vulnerabilities
    """

    def __init__(self):
        self.base_url = OSV_API_BASE

    async def query_by_cve(self, cve_id: str) -> list[dict]:
        """
        Query OSV by CVE ID.

        Args:
            cve_id: CVE identifier (e.g. CVE-2024-12345)

        Returns:
            List of OSV vulnerability records.
        """
        payload = {"cveIds": [cve_id]}

        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/query",
                json=payload,
            )

            if response.status_code != 200:
                logger.warning("OSV query by CVE %s returned %d", cve_id, response.status_code)
                return []

            data = response.json()
            return data.get("vulns", [])

    async def query_by_package(
        self,
        ecosystem: str,
        package_name: str,
        limit: int = 50,
    ) -> list[dict]:
        """
        Query OSV by package name within an ecosystem.

        Common ecosystems: npm, PyPI, Go, Rust, Debian, Alpine, pub, maven, gem, packagist, hex, osv
        """
        payload = {
            "package": {
                "name": package_name,
                "ecosystem": ecosystem,
            },
            "limit": limit,
        }

        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(f"{self.base_url}/query", json=payload)

            if response.status_code != 200:
                logger.warning(
                    "OSV query by package %s/%s returned %d",
                    ecosystem,
                    package_name,
                    response.status_code,
                )
                return []

            data = response.json()
            return data.get("vulns", [])

    async def list_recent(self, days_back: int = 7, ecosystem: str | None = None) -> list[dict]:
        """
        Get recently updated vulnerabilities.

        Uses OSV's batch query approach — queries for each ecosystem if not limited to one.
        """
        ecosystems = [ecosystem] if ecosystem else [
            "npm", "PyPI", "Go", "Rust", "Debian", "Alpine", "pub", "maven", "gem", "packagist", "hex"
        ]

        from datetime import timedelta

        cutoff = datetime.utcnow() - timedelta(days=days_back)
        all_vulns = []

        for eco in ecosystems:
            payload = {
                "package": {
                    "name": "",
                    "ecosystem": eco,
                },
                "search_after": cutoff.isoformat() + "Z",
                "limit": 100,
            }

            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    response = await client.post(f"{self.base_url}/query", json=payload)

                    if response.status_code != 200:
                        continue

                    data = response.json()
                    vulns = data.get("vulns", [])
                    all_vulns.extend(vulns)
            except Exception as e:
                logger.warning("OSV ecosystem %s query failed: %s", eco, e)

            await asyncio.sleep(0.1)  # Be gentle with the API

        logger.info("OSV feed: fetched %d vulns across %d ecosystems", len(all_vulns), len(ecosystems))
        return all_vulns


def _parse_osv_vuln(vuln: dict) -> dict | None:
    """Parse an OSV vulnerability record into an Argus Finding dict."""
    vuln_id = vuln.get("id", "")

    # Determine severity
    severity = "INFO"
    cvss_score = None
    cvss_vector = None

    severity_data = vuln.get("severity", [])
    if isinstance(severity_data, list):
        for s in severity_data:
            if s.get("type") == "CVSS_V3":
                cvss_score = s.get("score")
                cvss_vector = s.get("vectorString")
                break

    if cvss_score is not None:
        try:
            score = float(cvss_score)
            if score >= 9.0:
                severity = "CRITICAL"
            elif score >= 7.0:
                severity = "HIGH"
            elif score >= 4.0:
                severity = "MEDIUM"
            elif score > 0:
                severity = "LOW"
        except (TypeError, ValueError):
            pass

    # Get CWE
    cwe_id = None
    for problem in vuln.get("problemtype", {}).get("breadth", []):
        for cwe in problem.get("value", []):
            cwe_id = cwe.get("CWE-ID")
            if cwe_id:
                break
        if cwe_id:
            break

    # Get affected packages
    tags = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        name = pkg.get("name", "")
        eco = pkg.get("ecosystem", "")
        if name:
            tags.append(f"{eco}:{name}" if eco else name)

    # Get references
    references = []
    for ref in vuln.get("references", []):
        if ref.get("url"):
            references.append(ref["url"])

    # Get description — OSV uses plain strings, not localized lists
    description = ""
    summary_val = vuln.get("summary", "")
    if isinstance(summary_val, str):
        description = summary_val
    elif isinstance(summary_val, list):
        for d in summary_val:
            if isinstance(d, dict) and d.get("lang") == "en":
                description = d.get("value", "")
                break
    if not description:
        details_val = vuln.get("details", "")
        if isinstance(details_val, str):
            description = details_val
        elif isinstance(details_val, list):
            for d in details_val:
                if isinstance(d, dict) and d.get("lang") == "en":
                    description = d.get("value", "")
                    break

    return {
        "cve_id": vuln_id,
        "title": vuln.get("summary") or vuln_id,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cwe_id": cwe_id,
        "description": description[:2000],
        "source": "OSV",
        "references": references[:10],
        "tags": tags[:20],
    }


class OSVFeed:
    """High-level feed interface for OSV.dev."""

    def __init__(self, client: OSVClient | None = None):
        self.client = client or OSVClient()

    async def fetch_recent(self, days_back: int = 7) -> list[dict]:
        """Fetch vulnerabilities updated in the last N days."""
        vulns = await self.client.list_recent(days_back=days_back)
        findings = []
        for vuln in vulns:
            parsed = _parse_osv_vuln(vuln)
            if parsed:
                findings.append(parsed)
        return findings
