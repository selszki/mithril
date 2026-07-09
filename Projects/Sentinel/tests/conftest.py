#!/usr/bin/env python3
"""
Sentinel Test Fixtures
"""
import pytest, os, sys, tempfile

@pytest.fixture(autouse=True)
def isolate_db(monkeypatch, tmp_path):
    db = str(tmp_path / "sentinel_test.db")
    monkeypatch.setenv("SENTINEL_DB", db)
    yield db
