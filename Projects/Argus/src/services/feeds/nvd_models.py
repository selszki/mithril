"""NVD API response models (internal use by nvd.py)."""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class NVDCVEItem(BaseModel):
    """Minimal model of a NVD CVE item for parsing."""

    cve: dict = Field(description="The CVE data object")
    configurations: list[dict] = Field(default_factory=list)


class NVDCVEResponse(BaseModel):
    """NVD API v2 response wrapper."""

    resultsPerPage: int = 0
    startIndex: int = 0
    totalResults: int = 0
    vulnerabilities: list[dict] = Field(default_factory=list)


class NVDMetrics(BaseModel):
    """NVD metrics container — accepts any keys."""

    cvssMetricV31: list[dict] | None = None
    cvssMetricV30: list[dict] | None = None
    cvssMetricV2: list[dict] | None = None
