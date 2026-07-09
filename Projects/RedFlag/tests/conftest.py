#!/usr/bin/env python3
"""
RedFlag Test Fixtures
"""
import pytest, os, sys

@pytest.fixture(autouse=True)
def isolate_db(tmp_path, monkeypatch):
    """
    Clear REDFLAG_DB before each test so _db_path() picks up the per-test
    temp path from monkeypatch. TestAlerter overrides this in its own fixture.
    """
    monkeypatch.delenv("REDFLAG_DB", raising=False)
    monkeypatch.setenv("REDFLAG_DB", str(tmp_path / "redflag_test.db"))
    yield