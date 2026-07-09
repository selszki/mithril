"""LiteLLM enrichment service — Claude Sonnet via LiteLLM proxy adds actionable context to findings."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime

import httpx
from pydantic import BaseModel

from ..api.models import Finding, FindingSeverity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Enrichment prompt
# ---------------------------------------------------------------------------

ENRICHMENT_PROMPT = """You are a security intelligence analyst. Given the following CVE finding, provide structured enrichment in JSON format.

CVE: {cve_id}
Title: {title}
CVSS: {cvss_score} ({severity})
Description: {description}

Provide the following fields ONLY in valid JSON (no markdown, no explanation outside the JSON):
{{
  "expanded_description": "2-3 sentence plain-language explanation of the vulnerability and why it matters",
  "affected_products": ["list of known affected product patterns or categories"],
  "detection_rules": "Sigma-formatted detection rule for identifying exploitation attempts",
  "remediation": "Specific, actionable steps to remediate this vulnerability"
}}

Rules:
- expanded_description must be 2-3 sentences only
- affected_products: list of strings, can include package names, product categories, or library names
- detection_rules: valid Sigma YAML format (rule name, logsource, detection conditions)
- remediation: specific steps, not generic advice
- If information is not available for a field, use null/empty appropriately
- Never hallucinate product names; only include products explicitly mentioned in the CVE description or references
"""


class EnrichmentResult(BaseModel):
    """Result of enrichment for a single finding."""

    expanded_description: str | None = None
    affected_products: list[str] = []
    detection_rules: str | None = None
    remediation: str | None = None
    enrichment_model: str | None = None
    enrichment_error: str | None = None
    enrichment_attempts: int = 0


# ---------------------------------------------------------------------------
# LiteLLM client
# ---------------------------------------------------------------------------

class Enricher:
    """
    Enriches vulnerability findings using Claude Sonnet via LiteLLM proxy.

    Settings:
    - LITELLM_BASE_URL: Base URL of LiteLLM proxy (default: http://localhost:4000)
    - LITELLM_API_KEY: API key for LiteLLM (default: dummy/ostrich)
    - LITELLM_MODEL: Model name for enrichment (default: claude-primary)
    - MAX_ENRICHMENT_ATTEMPTS: Retry attempts before giving up (default: 3)
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        max_attempts: int = 3,
    ):
        self.base_url = (base_url or os.environ.get("LITELLM_BASE_URL", "http://localhost:4000")).rstrip("/")
        self.api_key = api_key or os.environ.get("LITELLM_API_KEY", "dummy/ostrich")
        self.model = model or os.environ.get("LITELLM_MODEL", "claude-primary")
        self.max_attempts = max_attempts
        logger.info(
            "Enricher initialized: base_url=%s model=%s max_attempts=%d",
            self.base_url,
            self.model,
            self.max_attempts,
        )

    async def enrich(self, finding: Finding) -> EnrichmentResult:
        """
        Enrich a single finding with AI-generated context.

        Calls claude-primary via LiteLLM /chat/completions with a structured prompt.
        Returns an EnrichmentResult. On error, returns result with enrichment_error set.
        """
        result = EnrichmentResult(enrichment_attempts=1, enrichment_model=self.model)

        prompt = ENRICHMENT_PROMPT.format(
            cve_id=finding.cve_id,
            title=finding.title,
            cvss_score=finding.cvss_score or "N/A",
            severity=finding.severity.value,
            description=finding.description or "No description provided.",
        )

        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
            "max_tokens": 1500,
        }

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        for attempt in range(1, self.max_attempts + 1):
            try:
                async with httpx.AsyncClient(timeout=60.0) as client:
                    response = await client.post(
                        f"{self.base_url}/chat/completions",
                        headers=headers,
                        json=payload,
                    )

                    if response.status_code == 429:
                        logger.warning("LiteLLM rate limited, attempt %d/%d", attempt, self.max_attempts)
                        if attempt < self.max_attempts:
                            await asyncio.sleep(2 ** attempt)
                            continue
                        result.enrichment_error = "Rate limited by LiteLLM"
                        return result

                    if response.status_code != 200:
                        body = response.text[:500]
                        result.enrichment_error = f"LiteLLM returned {response.status_code}: {body}"
                        logger.error("Enrichment failed for %s: %s", finding.cve_id, result.enrichment_error)
                        return result

                    data = response.json()
                    content = data.get("choices", [{}])[0].get("message", {}).get("content", "")

                    if not content:
                        result.enrichment_error = "Empty response from LiteLLM"
                        return result

                    # Strip markdown code fences if present
                    content = content.strip()
                    if content.startswith("```json"):
                        content = content[7:]
                    elif content.startswith("```"):
                        content = content[3:]
                    if content.endswith("```"):
                        content = content[:-3]
                    content = content.strip()

                    parsed = json.loads(content)
                    result.expanded_description = parsed.get("expanded_description")
                    result.affected_products = parsed.get("affected_products") or []
                    result.detection_rules = parsed.get("detection_rules")
                    result.remediation = parsed.get("remediation")
                    logger.info("Enriched %s successfully", finding.cve_id)
                    return result

            except json.JSONDecodeError as e:
                result.enrichment_error = f"Failed to parse JSON response: {e}"
                logger.error("JSON parse error for %s: %s (content: %s)", finding.cve_id, e, content[:200] if content else "empty")
                return result
            except httpx.TimeoutException:
                result.enrichment_error = "LiteLLM request timed out"
                logger.warning("Enrichment timeout for %s, attempt %d/%d", finding.cve_id, attempt, self.max_attempts)
                if attempt < self.max_attempts:
                    await asyncio.sleep(2 ** attempt)
                    continue
                return result
            except httpx.RequestError as e:
                result.enrichment_error = f"LiteLLM request error: {e}"
                logger.error("Network error during enrichment for %s: %s", finding.cve_id, e)
                if attempt < self.max_attempts:
                    await asyncio.sleep(2 ** attempt)
                    continue
                return result
            except Exception as e:
                result.enrichment_error = f"Unexpected error: {e}"
                logger.exception("Unexpected enrichment error for %s: %s", finding.cve_id, e)
                return result

        result.enrichment_error = f"Failed after {self.max_attempts} attempts"
        return result

    def build_enrichment_prompt(self, finding: Finding) -> str:
        """Build the enrichment prompt for a finding (useful for testing)."""
        return ENRICHMENT_PROMPT.format(
            cve_id=finding.cve_id,
            title=finding.title,
            cvss_score=finding.cvss_score or "N/A",
            severity=finding.severity.value,
            description=finding.description or "No description provided.",
        )


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_enricher_instance: Enricher | None = None


def get_enricher() -> Enricher:
    """Get or create the global Enricher instance."""
    global _enricher_instance
    if _enricher_instance is None:
        _enricher_instance = Enricher()
    return _enricher_instance
