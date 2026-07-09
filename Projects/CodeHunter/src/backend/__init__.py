# Backend package — exposes auth, models, main
from .auth import get_current_user, check_rate_limit, optional_user, TIER_LIMITS, generate_api_key, hash_api_key
from .models import (
    AnalyzeRequest, AnalyzeResponse, FindingModel,
    RagQueryRequest, RagQueryResponse, RagResult,
    ReportRequest, ReportResponse,
    ContributeRequest, ContributeResponse,
    HealthResponse, ServiceHealth,
    CodeSimilarityRequest, CodeSimilarityResponse,
)
from . import models

__all__ = [
    "get_current_user", "check_rate_limit", "optional_user", "TIER_LIMITS",
    "generate_api_key", "hash_api_key",
    "AnalyzeRequest", "AnalyzeResponse", "FindingModel",
    "RagQueryRequest", "RagQueryResponse", "RagResult",
    "ReportRequest", "ReportResponse",
    "ContributeRequest", "ContributeResponse",
    "HealthResponse", "ServiceHealth",
    "CodeSimilarityRequest", "CodeSimilarityResponse",
    "models",
]
