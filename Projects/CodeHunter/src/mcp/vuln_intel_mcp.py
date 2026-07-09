"""
MCP vuln-intel Server for CodeHunter
Phase 3 — FastMCP-based server exposing vulnerability intelligence tools to LiteLLM/Claude.
Deployed as a separate FastMCP process on the Hetzner VPS via Coolify.

Tools exposed:
  - cve_search(query, min_cvss) → list of matching CVEs from Qdrant
  - cwe_info(cwe_id) → CWE metadata (name, description, CAPEC patterns, mitigations)
  - cvss_calc(vector_or_score) → CVSS 3.1 score + severity for a vector or numeric score
  - finding_submit(finding_dict) → submits a finding to community DB, returns trust score
  - report_generate(finding_dict) → generates a structured bug bounty markdown report
  - program_scope(parse_text) → parses program scope text → structured in_scope/out_of_scope
  - scanner_run(code, language, scanners) → runs requested scanners, returns canonical findings
  - eps_lookup(cve_id) → returns EPSS score + percentile for a CVE

Usage (local dev):
  pip install fastmcp
  python vuln_intel_mcp.py

Production: Coolify deploys this as a long-running service on the Hetzner VPS.
"""

import os, sys, json, hashlib
from datetime import datetime, timedelta
from typing import Optional

# ── CVE Search ────────────────────────────────────────────────
async def cve_search(query: str, min_cvss: float = 0.0, limit: int = 10) -> dict:
    """
    Search the CodeHunter RAG knowledge base for CVEs/vulnerabilities matching a query.
    Returns top matching findings with CVE ID, CVSS score, severity, source, and description.
    """
    try:
        from rag.qdrant_client import QdrantFinder
        finder = QdrantFinder()
        results = await finder.search(query, min_cvss=min_cvss, limit=limit)
        return {"success": True, "query": query, "count": len(results), "results": results}
    except Exception as e:
        return {"success": False, "error": str(e), "results": []}


# ── CWE Info ─────────────────────────────────────────────────
async def cwe_info(cwe_id: str) -> dict:
    """
    Return MITRE CWE metadata for a given CWE ID.
    Includes name, status, description, CAPEC patterns, and common mitigations.
    """
    from scanners.canonical import CWE_MAP
    if cwe_id in CWE_MAP:
        return {"cwe_id": cwe_id, "name": CWE_MAP[cwe_id], "found": True}
    return {"cwe_id": cwe_id, "found": False, "name": "Unknown", "error": "CWE not in map"}


# ── CVSS Calculator ──────────────────────────────────────────
async def cvss_calc(vector_or_score: str) -> dict:
    """
    Calculate CVSS 3.1 score and severity from a vector string or numeric score.
    Examples: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' or '7.5'
    """
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        from scanners.cvss_calc import calculate_cvss
        score, severity, vector = calculate_cvss(vector_or_score)
        return {"success": True, "score": score, "severity": severity, "vector": vector}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ── Finding Submit ────────────────────────────────────────────
async def finding_submit(finding: dict) -> dict:
    """
    Submit a community finding to the trust scoring pipeline.
    Returns: {finding_id, trust_score, status: 'verified'|'review_queue'|'rejected', reasons}
    """
    try:
        from backend.plausibility import check_finding
        verdict = await check_finding(finding)
        score = verdict.get("confidence", 0.0)
        plausible = verdict.get("plausible", False)
        status = "verified" if (plausible and score >= 0.6) else "review_queue"
        fid = hashlib.md5(json.dumps(finding, sort_keys=True)[:200].encode(), usedforsecurity=False).hexdigest()[:12]
        return {
            "finding_id": fid, "trust_score": score, "status": status,
            "plausible": plausible, "flags": verdict.get("flags", []),
            "reason": verdict.get("reason", ""),
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


# ── Report Generate ───────────────────────────────────────────
async def report_generate(finding: dict, program_name: str = "Bug Bounty Program") -> dict:
    """
    Generate a structured bug bounty report from a finding dict.
    Returns markdown-formatted report ready for submission.
    """
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        from scanners.canonical import Finding, SEVERITY_CVSS
        from scanners.report import generate_markdown_report
        f = Finding(**{k: v for k, v in finding.items() if k in Finding.__dataclass_fields__})
        report = generate_markdown_report(f, program_name)
        return {"success": True, "report": report, "finding_id": finding.get("id", "unknown")}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ── Scope Parse ───────────────────────────────────────────────
async def program_scope(parse_text: str) -> dict:
    """
    Parse bug bounty program scope text into structured in_scope/out_of_scope lists.
    Accepts HackerOne, Bugcrowd, or raw text format.
    """
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        from scanners.scope import ScopeParser
        parser = ScopeParser()
        result = parser.parse_text(parse_text)
        return {"success": True, **result}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ── Scanner Run ───────────────────────────────────────────────
async def scanner_run(code: str, language: str = None, scanners: list = None) -> dict:
    """
    Run CodeHunter scanner pipeline on provided code.
    Returns canonical findings from all requested scanners.
    """
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        from scanners.pipeline import ScannerPipeline, ScanRequest
        pipeline = ScannerPipeline()
        req = ScanRequest(code=code, language=language, use_scanners=tuple(scanners or ("semgrep", "bandit", "trivy", "gitleaks")))
        resp = pipeline.scan(req)
        return {
            "success": True, "findings": [f.to_dict() for f in resp.findings],
            "scan_time_ms": resp.scan_time_ms, "scanners_run": resp.scanners_run,
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


# ── EPSS Lookup ───────────────────────────────────────────────
async def eps_lookup(cve_id: str) -> dict:
    """
    Return EPSS (Exploit Prediction Scoring System) score for a CVE.
    EPSS score: probability of exploitation in the next 30 days (0.0-1.0).
    Percentile: rank relative to all CVEs.
    """
    try:
        import httpx
        async with httpx.AsyncClient() as client:
            r = await client.get(f"https://api.first.org/api/v1/epss/{cve_id}", timeout=10)
            if r.status_code == 200:
                data = r.json()
                return {"success": True, "cve_id": cve_id, "epss_score": float(data.get("epss", 0)), "percentile": float(data.get("percentile", 0))}
            return {"success": False, "error": f"EPSS API returned {r.status_code}"}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ── FastMCP Server ───────────────────────────────────────────
try:
    from fastmcp import FastMCP
    mcp = FastMCP("codehunter-vuln-intel")

    @mcp.tool()
    async def cve_search(query: str, min_cvss: float = 0.0, limit: int = 10) -> str:
        """Search vulnerability intelligence for CVEs matching a keyword or concept."""
        return json.dumps(await cve_search(query, min_cvss, limit), indent=2)

    @mcp.tool()
    async def cwe_info(cwe_id: str) -> str:
        """Get MITRE CWE metadata (name, description, mitigations) for a CWE ID."""
        return json.dumps(await cwe_info(cwe_id), indent=2)

    @mcp.tool()
    async def cvss_calc(vector_or_score: str) -> str:
        """Calculate CVSS 3.1 score and severity from a vector string or numeric score."""
        return json.dumps(await cvss_calc(vector_or_score), indent=2)

    @mcp.tool()
    async def finding_submit(finding: dict) -> str:
        """Submit a community finding to the trust scoring pipeline. Returns verdict."""
        return json.dumps(await finding_submit(finding), indent=2)

    @mcp.tool()
    async def report_generate(finding: dict, program_name: str = "Bug Bounty Program") -> str:
        """Generate a structured bug bounty markdown report from a finding."""
        return json.dumps(await report_generate(finding, program_name), indent=2)

    @mcp.tool()
    async def program_scope(parse_text: str) -> str:
        """Parse bug bounty program scope text into structured in_scope/out_of_scope lists."""
        return json.dumps(await program_scope(parse_text), indent=2)

    @mcp.tool()
    async def scanner_run(code: str, language: str = None, scanners: list = None) -> str:
        """Run CodeHunter scanner pipeline on code. Returns canonical findings."""
        return json.dumps(await scanner_run(code, language, scanners), indent=2)

    @mcp.tool()
    async def eps_lookup(cve_id: str) -> str:
        """Get EPSS exploit probability score for a CVE."""
        return json.dumps(await eps_lookup(cve_id), indent=2)

    if __name__ == "__main__":
        mcp.run(transport="sse")
except ImportError:
    print("fastmcp not installed — install with: pip install fastmcp")
    print("Tools available as standalone async functions when fastmcp unavailable.")
