"""
LLM Plausibility Checker for Community Findings
Uses LiteLLM (existing Mithril infrastructure) to screen finding submissions
for internal consistency before they enter the shared intel DB.
Phase 3 — Trust Scoring Pipeline.
"""
import os, json
from typing import Optional

try:
    from litellm import acompletion
    HAS_LITELLM = True
except ImportError:
    HAS_LITELLM = False


SYSTEM_PROMPT = """You are a security vulnerability plausibility auditor. Evaluate whether a submitted bug bounty finding appears internally consistent and technically plausible. Respond ONLY with valid JSON: {"plausible": true/false, "confidence": 0.0-1.0, "flags": ["issue1", ...], "reason": "one sentence"}"""

FINDING_PROMPT = """Evaluate this bug bounty finding:

Title: {title}
Scanner: {scanner}
Severity: {severity}
CWE: {cwe}
CVE: {cve}
Language: {language}
Framework: {framework}
Snippet: {snippet}
Description: {description}
Remediation: {remediation}
Impact: {impact}

Check for:
1. Severity matches CWE and description
2. Snippet is consistent with the vulnerability type
3. CWE matches the vulnerability described
4. Language/framework matches the code
5. Remediation is specific and actionable
6. No impossible claims (e.g. SQLi in compiled binary, XSS in Python backend)

Respond ONLY with JSON."""


async def check_finding(finding: dict) -> dict:
    """Returns plausibility verdict from LLM."""
    if not HAS_LITELLM:
        return _heuristic_check(finding)

    prompt = FINDING_PROMPT.format(
        title=finding.get("title", ""),
        scanner=finding.get("scanner_source", ""),
        severity=finding.get("severity", ""),
        cwe=finding.get("cwe_id", "none"),
        cve=finding.get("cve_id", "none"),
        language=finding.get("language", "unknown"),
        framework=finding.get("framework", "unknown"),
        snippet=(finding.get("snippet") or "")[:300],
        description=(finding.get("description") or "")[:300],
        remediation=(finding.get("remediation") or "")[:300],
        impact=(finding.get("impact") or "")[:200],
    )

    try:
        resp = await acompletion(
            model=os.getenv("LITELLM_MODEL", "claude-primary"),
            messages=[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
            temperature=0.1, max_tokens=300,
        )
        raw = resp.choices[0].message.content.strip()
        # Strip markdown code fences if present
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        return json.loads(raw.strip())
    except Exception as e:
        return _heuristic_check(finding)


def _heuristic_check(f: dict) -> dict:
    """Fallback when LiteLLM unavailable."""
    flags, score = [], 0.7
    title = (f.get("title") or "").lower()
    sev = f.get("severity", "")
    cwe = f.get("cwe_id", "")
    snippet = (f.get("snippet") or "").lower()
    desc = (f.get("description") or "").lower()
    lang = (f.get("language") or "").lower()
    framework = (f.get("framework") or "").lower()

    # CWE/severity mismatch
    if cwe and sev:
        mismatch = False
        if sev == "CRITICAL" and cwe in ("CWE-200", "CWE-522", "CWE-295"):
            mismatch = True
        if sev == "INFO" and cwe in ("CWE-78", "CWE-89", "CWE-306"):
            mismatch = True
        if mismatch:
            flags.append("severity_cwe_mismatch")
            score -= 0.3

    # Impossible: SQL injection in shell script
    if ("sql" in title or "sql" in desc) and "shell" in (lang + framework):
        flags.append("impossible_context")
        score -= 0.4

    # Impossible: XSS in Python with no HTML context
    if ("xss" in title or "cross-site" in desc) and "python" in lang and "html" not in framework:
        flags.append("unlikely_context")
        score -= 0.2

    # Empty description
    if not f.get("description"):
        flags.append("no_description")
        score -= 0.1

    # No remediation
    if not f.get("remediation"):
        flags.append("no_remediation")
        score -= 0.1

    # CWE-200 (info exposure) marked CRITICAL
    if cwe == "CWE-200" and sev == "CRITICAL":
        flags.append("cwe_sev_mismatch_cwe200")
        score -= 0.2

    plausible = score >= 0.4 and len([f for f in flags if "mismatch" in f or "impossible" in f]) == 0
    return {"plausible": plausible, "confidence": max(0.0, min(1.0, score)), "flags": flags, "reason": "Heuristic fallback — LiteLLM unavailable"}


def sync_check_finding(finding: dict) -> dict:
    """Synchronous wrapper for non-async contexts."""
    import asyncio
    return asyncio.run(check_finding(finding))


if __name__ == "__main__":
    test = {
        "title": "SQL Injection in login endpoint",
        "severity": "HIGH",
        "scanner_source": "community",
        "cwe_id": "CWE-89",
        "language": "python",
        "framework": "django",
        "snippet": "query = 'SELECT * FROM users WHERE id=' + request.params.id",
        "description": "SQL injection via unvalidated user input in the login endpoint",
        "remediation": "Use parameterized queries",
    }
    import asyncio
    result = asyncio.run(check_finding(test))
    print(json.dumps(result, indent=2))
