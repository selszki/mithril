#!/usr/bin/env python3
"""
CodeHunter Test Fixtures
"""
import pytest, os, sys

@pytest.fixture(autouse=True)
def mock_env(monkeypatch):
    # Mock all external service keys so tests run without credentials
    for key in ["HIBP_API_KEY", "VT_API_KEY", "DEHASHED_API_KEY", "LEAKCHECK_API_KEY",
                "QDRANT_URL", "QDRANT_COLLECTION", "REDIS_URL", "DATABASE_URL"]:
        monkeypatch.setenv(key, "")
