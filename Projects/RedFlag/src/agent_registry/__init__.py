"""Agent Registry — Track autonomous coding agents."""
from .agent_registry import (
    register_agent, get_agent, list_agents, update_heartbeat,
    deregister_agent, get_dormant_agents, validate_agent_secret,
    record_commit, detect_regression, get_agent_score_trend,
    get_agent_avg_scores, get_agent_leaderboard,
    RegressionResult,
    _init_db,
)
from models import AgentProfile, AgentRegisterRequest, AgentHeartbeat, AgentStatus

__all__ = [
    "register_agent", "get_agent", "list_agents", "update_heartbeat",
    "deregister_agent", "get_dormant_agents", "validate_agent_secret",
    "record_commit", "detect_regression", "get_agent_score_trend",
    "get_agent_avg_scores", "get_agent_leaderboard",
    "RegressionResult",
    "AgentProfile", "AgentRegisterRequest", "AgentHeartbeat", "AgentStatus",
]
