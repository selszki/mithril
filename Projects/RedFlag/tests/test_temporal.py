#!/usr/bin/env python3
"""
RedFlag Temporal Diff Tracking Tests — commit history, regression, leaderboard.
"""
import pytest, sys, os, sqlite3
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from agent_registry.agent_registry import (
    _init_db, register_agent, get_agent, list_agents,
    record_commit, detect_regression, get_agent_score_trend,
    get_agent_avg_scores, get_agent_leaderboard, RegressionResult,
    update_heartbeat, AgentStatus,
)
from models import AgentRegisterRequest


@pytest.fixture(autouse=True)
def isolate_db(tmp_path, monkeypatch):
    monkeypatch.delenv("REDFLAG_DB", raising=False)
    db_path = str(tmp_path / "temporal_test.db")
    monkeypatch.setenv("REDFLAG_DB", db_path)
    _init_db()
    yield
    # cleanup handled by tmp_path


class TestCommitHistory:
    def test_record_and_retrieve_commits(self, tmp_path, monkeypatch):
        db = str(tmp_path / "history_test.db")
        monkeypatch.setenv("REDFLAG_DB", db)
        _init_db()

        req = AgentRegisterRequest(name="test-agent", owner_email="test@example.com", language="python")
        agent = register_agent(req)

        # Record 3 commits with descending scores (regression scenario)
        record_commit(
            agent_id=agent.id, commit_hash="aaa", file_path="a.py",
            language="python", overall_score=85.0, security_score=90.0,
            style_score=80.0, architecture_score=85.0, reference_score=80.0,
        )
        record_commit(
            agent_id=agent.id, commit_hash="bbb", file_path="b.py",
            language="python", overall_score=70.0, security_score=75.0,
            style_score=70.0, architecture_score=65.0, reference_score=70.0,
        )
        record_commit(
            agent_id=agent.id, commit_hash="ccc", file_path="c.py",
            language="python", overall_score=55.0, security_score=60.0,
            style_score=55.0, architecture_score=50.0, reference_score=55.0,
        )

        trend = get_agent_score_trend(agent.id)
        assert len(trend) == 3
        # oldest first
        assert trend[0]["score"] == 85.0
        assert trend[2]["score"] == 55.0

    def test_detect_regression(self, tmp_path, monkeypatch):
        db = str(tmp_path / "regression_test.db")
        monkeypatch.setenv("REDFLAG_DB", db)
        _init_db()

        req = AgentRegisterRequest(name="regress-agent", owner_email="test@example.com", language="python")
        agent = register_agent(req)

        # Simulate declining scores
        scores = [80.0, 75.0, 70.0, 65.0, 60.0]
        for i, score in enumerate(scores):
            record_commit(
                agent_id=agent.id, commit_hash=f"hash{i}", file_path="f.py",
                language="python", overall_score=score,
                security_score=score, style_score=score,
                architecture_score=score, reference_score=score,
            )

        result = detect_regression(agent.id, window_size=5, score_delta_threshold=10.0)
        assert result.regression_detected is True
        assert result.streak_direction == "regressing"
        assert result.score_delta == -20.0  # 80 → 60
        assert len(result.commit_history) == 5

    def test_detect_improvement_no_regression(self, tmp_path, monkeypatch):
        db = str(tmp_path / "improve_test.db")
        monkeypatch.setenv("REDFLAG_DB", db)
        _init_db()

        req = AgentRegisterRequest(name="improve-agent", owner_email="test@example.com", language="python")
        agent = register_agent(req)

        scores = [50.0, 55.0, 60.0, 65.0, 70.0]
        for i, score in enumerate(scores):
            record_commit(
                agent_id=agent.id, commit_hash=f"hash{i}", file_path="f.py",
                language="python", overall_score=score,
                security_score=score, style_score=score,
                architecture_score=score, reference_score=score,
            )

        result = detect_regression(agent.id, window_size=5, score_delta_threshold=10.0)
        assert result.regression_detected is False
        assert result.streak_direction == "improving"
        assert result.score_delta == 20.0

    def test_detect_regression_below_threshold(self, tmp_path, monkeypatch):
        db = str(tmp_path / "threshold_test.db")
        monkeypatch.setenv("REDFLAG_DB", db)
        _init_db()

        req = AgentRegisterRequest(name="thresh-agent", owner_email="test@example.com", language="python")
        agent = register_agent(req)

        # Only -5 drop (below 10-point threshold) → no regression
        record_commit(agent.id, "h1", "f.py", "python", 80.0, 80.0, 80.0, 80.0, 80.0)
        record_commit(agent.id, "h2", "f.py", "python", 75.0, 75.0, 75.0, 75.0, 75.0)

        result = detect_regression(agent.id, window_size=5, score_delta_threshold=10.0)
        assert result.regression_detected is False

    def test_no_regression_with_insufficient_history(self, tmp_path, monkeypatch):
        db = str(tmp_path / "short_history.db")
        monkeypatch.setenv("REDFLAG_DB", db)
        _init_db()

        req = AgentRegisterRequest(name="short-agent", owner_email="test@example.com", language="python")
        agent = register_agent(req)

        record_commit(agent.id, "h1", "f.py", "python", 50.0, 50.0, 50.0, 50.0, 50.0)

        result = detect_regression(agent.id, window_size=5)
        assert result.regression_detected is False
        assert result.previous_score is None

    def test_average_scores(self, tmp_path, monkeypatch):
        db = str(tmp_path / "avg_test.db")
        monkeypatch.setenv("REDFLAG_DB", db)
        _init_db()

        req = AgentRegisterRequest(name="avg-agent", owner_email="test@example.com", language="python")
        agent = register_agent(req)

        for score in [80.0, 84.0]:
            record_commit(agent.id, "h", "f.py", "python", score, score, score, score, score)

        avg = get_agent_avg_scores(agent.id, window_commits=10)
        assert avg["commit_count"] == 2
        assert avg["avg_overall"] == 82.0

    def test_leaderboard_ranking(self, tmp_path, monkeypatch):
        db = str(tmp_path / "leaderboard.db")
        monkeypatch.setenv("REDFLAG_DB", db)
        _init_db()

        # Create two agents
        a1_req = AgentRegisterRequest(name="high-scorer", owner_email="a1@example.com", language="python")
        a2_req = AgentRegisterRequest(name="low-scorer", owner_email="a2@example.com", language="python")
        a1 = register_agent(a1_req)
        a2 = register_agent(a2_req)

        record_commit(a1.id, "h1", "f.py", "python", 90.0, 90.0, 90.0, 90.0, 90.0)
        record_commit(a2.id, "h2", "f.py", "python", 50.0, 50.0, 50.0, 50.0, 50.0)

        board = get_agent_leaderboard(limit=10, window_commits=10)
        assert len(board) == 2
        # highest average first
        assert board[0]["name"] == "high-scorer"
        assert board[0]["avg_score"] == 90.0
        assert board[1]["name"] == "low-scorer"
        # high-scorer has improving trend (only 1 commit → stable, but streak_length 0)
        assert board[0]["trend"] == "stable"
        assert board[0]["score_delta"] == 0.0


class TestRegressionResultDataclass:
    def test_regression_result_fields(self):
        result = RegressionResult(
            agent_id="test",
            regression_detected=True,
            previous_score=80.0,
            current_score=60.0,
            score_delta=-20.0,
            streak_direction="regressing",
            streak_length=3,
            trend_threshold=10.0,
            commit_history=[],
        )
        assert result.regression_detected is True
        assert result.score_delta == -20.0
        assert result.streak_direction == "regressing"
