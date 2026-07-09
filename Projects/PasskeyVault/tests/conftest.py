import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest
from fastapi.testclient import TestClient

@pytest.fixture
def client():
    import api.main as m
    return TestClient(m.app)