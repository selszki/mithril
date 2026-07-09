"""GitHub Security Advisories (GHSA) feed connector via GraphQL API.

Docs: https://docs.github.com/en/rest/security-advisories/gathering-security-advisories

Requires GITHUB_TOKEN environment variable (personal access token with repo scope).
Rate limit: 5000/hr for authenticated requests.
"""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime
from typing import Any

import httpx

logger = logging.getLogger(__name__)

GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"


# Minimal GraphQL query for security advisories
GHSA_QUERY = """
query SecurityAdvisories(
  $first: Int!
  $publishedAfter: DateTime
  $orderBy: SecurityAdvisoryOrderField = PUBLISHED_AT
  $orderDirection: OrderDirection = DESC
) {
  securityAdvisories(
    first: $first
    publishedAfter: $publishedAfter
    orderBy: { field: $orderBy, direction: $orderDirection }
  ) {
    nodes {
      ghsaId
      publishedAt
      updatedAt
      severity
      cvss {
        score
        vectorString
      }
      cwes(first: 5) {
        nodes {
          cweId
          name
        }
      }
      vulnerabilities(first: 10) {
        nodes {
          package {
            ... on SoftwarePackage {
              name
              ecosystem
            }
          }
          versionvulnerable
          firstPatchedVersion {
            identifier
          }
        }
      }
      references {
        url
      }
      description
      title
    }
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}
"""


class GHSClient:
    """
    Client for GitHub's GraphQL Security Advisory API.

    Fetch advisories published after a given date, ordered by publish date.
    """

    def __init__(self, token: str | None = None):
        self.token = token or os.environ.get("GITHUB_TOKEN", "")
        if not self.token:
            raise GHSAConfigError("GITHUB_TOKEN environment variable is required")
        self._graphql_url = GITHUB_GRAPHQL_URL
        self._per_page = 100

    async def fetch_advisories(
        self,
        published_after: datetime | None = None,
        limit: int = 500,
    ) -> list[dict]:
        """
        Fetch GHSA records.

        Args:
            published_after: Only advisories published after this datetime.
            limit: Maximum number of advisories to fetch (default 500).

        Returns:
            List of advisory records as dicts.
        """
        advisories = []
        cursor = None
        has_next_page = True

        while has_next_page and len(advisories) < limit:
            variables = {
                "first": min(self._per_page, limit - len(advisories)),
                "publishedAfter": published_after.isoformat() + "Z" if published_after else None,
                "orderBy": "PUBLISHED_AT",
                "orderDirection": "DESC",
            }
            if cursor:
                variables["after"] = cursor

            headers = {
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "Accept": "application/vnd.github.hawkgirl-preview+json",
            }

            async with httpx.AsyncClient(timeout=60.0) as client:
                response = await client.post(
                    self._graphql_url,
                    json={"query": GHSA_QUERY, "variables": variables},
                    headers=headers,
                )

                if response.status_code == 401:
                    raise GHSAAuthError("Invalid GITHUB_TOKEN")
                if response.status_code == 403:
                    raise GHSAAuthError(f"Forbidden: {response.text[:200]}")
                if response.status_code != 200:
                    raise GHSAAPIError(f"GitHub GraphQL returned {response.status_code}")

            data = response.json()
            if "errors" in data:
                raise GHSAAPIError(f"GraphQL errors: {data['errors']}")

            result = data.get("data", {}).get("securityAdvisories", {})
            nodes = result.get("nodes", [])
            page_info = result.get("pageInfo", {})

            for node in nodes:
                advisory = _parse_ghsa_node(node)
                if advisory:
                    advisories.append(advisory)

            has_next_page = page_info.get("hasNextPage", False)
            cursor = page_info.get("endCursor")

            if not has_next_page:
                break

            # Respect rate limits between pages
            await asyncio.sleep(0.5)

        logger.info("GHSA feed: fetched %d advisories", len(advisories))
        return advisories


def _severity_to_enum(severity: str | None) -> str:
    """Normalize GHSA severity to FindingSeverity string."""
    mapping = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "NONE": "INFO",
    }
    return mapping.get(severity or "", "INFO")


def _parse_ghsa_node(node: dict) -> dict | None:
    """Parse a GHSA GraphQL node into an Argus Finding dict."""
    ghsa_id = node.get("ghsaId", "")
    cve_id = ghsa_id  # GHSA IDs are separate from CVE IDs; some have CVE links embedded

    title = node.get("title") or cve_id
    description = node.get("description") or ""
    severity_str = node.get("severity", "MEDIUM")
    severity = _severity_to_enum(severity_str)

    cvss = node.get("cvss") or {}
    cvss_score = cvss.get("score")
    cvss_vector = cvss.get("vectorString")

    # Get CWE IDs
    cwe_nodes = (node.get("cwes") or {}).get("nodes", [])
    cwe_ids = [c["cweId"] for c in cwe_nodes if c.get("cweId")]
    cwe_id = cwe_ids[0] if cwe_ids else None

    # Get affected packages
    tags = []
    vuln_nodes = (node.get("vulnerabilities") or {}).get("nodes", [])
    for vn in vuln_nodes:
        pkg = vn.get("package") or {}
        name = pkg.get("name", "")
        ecosystem = pkg.get("ecosystem", "")
        if name:
            tags.append(f"{ecosystem}:{name}" if ecosystem else name)

    # Get references
    references = [r["url"] for r in node.get("references", []) if r.get("url")]

    return {
        "cve_id": cve_id,
        "title": title[:500],
        "severity": severity,
        "cvss_score": float(cvss_score) if cvss_score else None,
        "cvss_vector": cvss_vector,
        "cwe_id": cwe_id,
        "description": description,
        "source": "GHSA",
        "references": references[:10],
        "tags": tags[:20],
    }


class GHSFeed:
    """High-level feed interface for GitHub Security Advisories."""

    def __init__(self, client: GHSClient | None = None):
        self.client = client or GHSClient()

    async def fetch_recent(self, days_back: int = 7) -> list[dict]:
        """Fetch advisories published in the last N days."""
        from datetime import timedelta

        start = datetime.utcnow() - timedelta(days=days_back)
        return await self.client.fetch_advisories(published_after=start)


class GHSAConfigError(Exception):
    """Raised when GHSA configuration is invalid."""


class GHSAAuthError(GHSAConfigError):
    """Raised when GitHub auth fails."""


class GHSAAPIError(Exception):
    """Raised when GitHub GraphQL API returns an error."""
