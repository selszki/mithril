"""IronGate Test Fixtures"""
import pytest, os, sys

# Set PYTHONPATH to src/ so tests can use `from ebpf.probe import...` etc.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))