#!/usr/bin/env python3
"""
RedFlag Alert Types — Extended alert taxonomy for agent monitoring.
"""
from enum import Enum


class AgentAlertType(str, Enum):
    # Code quality
    AGENT_CODE_LOW_SCORE = "agent_code_low_score"
    AGENT_SECURITY_VULNERABILITY = "agent_security_vulnerability"
    AGENT_ARCHITECTURE_ANTI_PATTERN = "agent_architecture_anti_pattern"
    AGENT_NEW_PATTERN = "agent_new_pattern"
    AGENT_DEPENDENCY_RISK = "agent_dependency_risk"

    # Agent lifecycle
    AGENT_DORMANT = "agent_dormant"
    AGENT_SUSPECTED_COMPROMISED = "agent_suspected_compromised"
    AGENT_RATE_LIMIT_WARNING = "agent_rate_limit_warning"

    # Reference DB
    REFERENCE_DB_STALE = "reference_db_stale"
    REFERENCE_DB_LOW_COVERAGE = "reference_db_low_coverage"


# Map to RedFlag existing AlertType for alerter compatibility
ALERT_TYPE_TO_REDFLAG = {
    AgentAlertType.AGENT_CODE_LOW_SCORE: "agent_code_low_score",
    AgentAlertType.AGENT_SECURITY_VULNERABILITY: "agent_security_vulnerability",
    AgentAlertType.AGENT_ARCHITECTURE_ANTI_PATTERN: "agent_architecture_anti_pattern",
    AgentAlertType.AGENT_NEW_PATTERN: "agent_new_pattern",
    AgentAlertType.AGENT_DEPENDENCY_RISK: "agent_dependency_risk",
    AgentAlertType.AGENT_DORMANT: "agent_dormant",
    AgentAlertType.AGENT_SUSPECTED_COMPROMISED: "agent_suspected_compromised",
    AgentAlertType.AGENT_RATE_LIMIT_WARNING: "agent_rate_limit_warning",
    AgentAlertType.REFERENCE_DB_STALE: "reference_db_stale",
    AgentAlertType.REFERENCE_DB_LOW_COVERAGE: "reference_db_low_coverage",
}