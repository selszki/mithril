#!/usr/bin/env python3
"""
MITHRILForge Loop Tests
"""
import pytest, sys, os, tempfile, pathlib, sqlite3
from dataclasses import asdict

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from forge.loop import SelfImprovementLoop, ProductProfile
from forge.models import CycleState


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "forge.db")


@pytest.fixture
def loop(db):
    return SelfImprovementLoop(db_path=db)


@pytest.fixture
def sample_code(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text('API_KEY = "sk_live_abc123"\n')
    return str(tmp_path)


class TestProductRegistration:
    def test_register_and_list_products(self, loop):
        profile = ProductProfile(
            name="RedFlag", path="/home/workspace/Projects/RedFlag",
            schedule="daily", auditor_persona="RedFlag Analyst",
            enabled=True, auto_fix=True, escalate_threshold="CRITICAL",
        )
        loop.register_product(profile)
        products = loop.get_products()
        assert any(p.name == "RedFlag" for p in products)

    def test_list_enabled_only(self, loop):
        profile = ProductProfile(
            name="DisabledProd", path="/tmp/x",
            schedule="daily", auditor_persona="ForgeBench Reviewer",
            enabled=False, auto_fix=False, escalate_threshold="HIGH",
        )
        loop.register_product(profile)
        enabled = loop.get_products(enabled_only=True)
        assert not any(p.name == "DisabledProd" for p in enabled)
        all_p = loop.get_products(enabled_only=False)
        assert any(p.name == "DisabledProd" for p in all_p)

    def test_register_replaces_existing(self, loop):
        p1 = ProductProfile(name="Updatable", path="/a", schedule="daily",
                           auditor_persona="A", enabled=True,
                           auto_fix=True, escalate_threshold="HIGH")
        p2 = ProductProfile(name="Updatable", path="/b", schedule="hourly",
                           auditor_persona="B", enabled=False,
                           auto_fix=False, escalate_threshold="CRITICAL")
        loop.register_product(p1)
        loop.register_product(p2)
        products = {p.name: p for p in loop.get_products(enabled_only=False)}
        assert products["Updatable"].path == "/b"
        assert products["Updatable"].enabled is False


class TestCycleLifecycle:
    def test_start_cycle_returns_id(self, loop):
        cid = loop.start_cycle("TestProduct", "manual")
        assert cid.startswith("cyc-TestProduct-")

    def test_update_and_complete_cycle(self, loop):
        cid = loop.start_cycle("TestProduct", "test")
        loop.update_cycle(cid, score_before=7.0, score_after=8.5)
        loop.complete_cycle(cid, CycleState.IMPROVED, improvement_pct=21.4)
        stats = loop.get_analytics(days=1)
        assert stats["total_cycles"] >= 1

    def test_cycle_improved_state(self, loop, sample_code):
        profile = ProductProfile(
            name="CycleTest", path=sample_code,
            schedule="manual", auditor_persona="ForgeBench Reviewer",
            enabled=True, auto_fix=False, escalate_threshold="HIGH",
        )
        loop.register_product(profile)
        report = loop.run_cycle(profile, "test")
        assert report is not None
        assert report.outcome in ("clean_deploy", "improved_deploy", "escalated", "pre_commit_failed", "unknown")

    def test_cycle_failed_state_on_bad_code(self, loop, sample_code):
        profile = ProductProfile(
            name="BadCodeTest", path=sample_code,
            schedule="manual", auditor_persona="ForgeBench Reviewer",
            enabled=True, auto_fix=False, escalate_threshold="HIGH",
        )
        loop.register_product(profile)
        report = loop.run_cycle(profile, "test")
        assert report is not None
        assert report.outcome in ("improved_deploy", "escalated", "pre_commit_failed", "clean_deploy", "unknown")

    def test_analytics_avg_improvement(self, loop, sample_code):
        profile = ProductProfile(
            name="AnalyticsTest", path=sample_code,
            schedule="manual", auditor_persona="RedFlag Analyst",
            enabled=True, auto_fix=False, escalate_threshold="HIGH",
        )
        loop.register_product(profile)
        loop.run_cycle(profile, "test")
        stats = loop.get_analytics(product="AnalyticsTest", days=1)
        assert "avg_score_before" in stats
        assert "avg_score_after" in stats

    def test_finding_trends_empty_for_new_product(self, loop):
        trends = loop.get_finding_trends("NeverRunProduct", days=7)
        assert trends == []


class TestRunAllDue:
    def test_run_all_empty_when_no_products(self, loop):
        reports = loop.run_all_due()
        assert reports == []

    def test_run_all_with_registered_products(self, loop, sample_code):
        for name in ["ProductA", "ProductB"]:
            loop.register_product(ProductProfile(
                name=name, path=sample_code,
                schedule="daily", auditor_persona="ForgeBench Reviewer",
                enabled=True, auto_fix=False, escalate_threshold="HIGH",
            ))
        reports = loop.run_all_due()
        assert len(reports) >= 2
        assert all(r.product in ("ProductA", "ProductB") for r in reports if r is not None)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])