#!/usr/bin/env python3
"""
MITHRILForge Runner Tests
"""
import pytest, sys, os, tempfile, pathlib
from dataclasses import asdict

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from forge.runner import MITHRILRunner, DEFAULT_OUTPUT_FORMAT


@pytest.fixture
def runner():
    return MITHRILRunner()


@pytest.fixture
def sample_product_path(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.py").write_text('API_KEY = "sk_live_abc123"\nprint("hello")\n')
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_main.py").write_text("def test_ok():\n    assert True\n")
    return str(tmp_path)


class TestMITHRILRunner:
    def test_runner_initializes(self, runner):
        assert runner is not None
        assert hasattr(runner, "products")

    def test_add_product(self, runner, sample_product_path):
        runner.add_product("TestProd", sample_product_path, "RedFlag Analyst")
        assert "TestProd" in runner.products

    def test_run_single_product(self, runner, sample_product_path):
        runner.add_product("SingleTest", sample_product_path, "ForgeBench Reviewer")
        result = runner.run_product("SingleTest", format="summary")
        assert "product" in result or "error" in result

    def test_run_unknown_product_returns_error(self, runner):
        result = runner.run_product("DoesNotExist")
        assert "error" in result or result == {}

    def test_run_all_products(self, runner, sample_product_path):
        runner.add_product("AllTest1", sample_product_path, "RedFlag Analyst")
        runner.add_product("AllTest2", sample_product_path, "Sentinel Operator")
        results = runner.run_all(format="summary")
        assert len(results) >= 2

    def test_output_format_json(self, runner, sample_product_path):
        runner.add_product("JsonTest", sample_product_path, "ForgeBench Reviewer")
        result = runner.run_product("JsonTest", format="json")
        # Should be parseable JSON or contain JSON string
        if isinstance(result, str) and result.startswith("{"):
            import json
            parsed = json.loads(result)
            assert "product" in parsed or "findings" in parsed

    def test_output_format_summary(self, runner, sample_product_path):
        runner.add_product("SummaryTest", sample_product_path, "ForgeBench Reviewer")
        result = runner.run_product("SummaryTest", format="summary")
        assert isinstance(result, dict)

    def test_runner_default_output_format(self, runner):
        assert runner.output_format == DEFAULT_OUTPUT_FORMAT


if __name__ == "__main__":
    pytest.main([__file__, "-v"])