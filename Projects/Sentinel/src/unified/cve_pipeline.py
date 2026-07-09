"""
CVE Enrichment Pipeline — MITHRIL Unified Intelligence Layer
Fetches CVE data from NVD, CISA KEV, and GitHub Advisories.
Enriches unified alerts with CVE context.
"""
import os, json, sqlite3, time, logging
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError
from dataclasses import dataclass
import threading

logger = logging.getLogger("sentinel.cve")

NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
KEV_API_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GH_ADVISORIES_URL = "https://api.github.com/advisories"
SENTINEL_DB = os.environ.get("SENTINEL_DB", "/tmp/sentinel.db")

# ── Simple HTTP client (no requests dependency needed) ───────────────────────

def _fetch_json(url: str, headers: dict = None, timeout: int = 15) -> Optional[dict]:
    req = Request(url, headers=headers or {})
    try:
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except URLError as e:
        logger.warning(f"[CVE] Failed to fetch {url}: {e}")
        return None


# ── CVE Fetchers ───────────────────────────────────────────────────────────

def fetch_nvd_cve(cve_id: str) -> Optional[dict]:
    """
    Fetch CVE details from NVD API v2.
    Requires NVD_API_KEY for rate-limited access (12 hours behind real-time).
    Falls back to CIRCL CVE search if no API key.
    """
    if NVD_API_KEY:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        headers = {"apiKey": NVD_API_KEY}
        data = _fetch_json(url, headers=headers)
        if data and "vulnerabilities" in data:
            return _parse_nvd_response(data)
    # Fallback: CIRCL CVE API (no auth, public)
    url = f"https://cve.circl.lu/api/cve/{cve_id}"
    data = _fetch_json(url)
    if data:
        return _parse_circl_response(data)
    return None


def fetch_cisa_kev() -> dict[str, dict]:
    """Fetch the full CISA KEV catalog."""
    data = _fetch_json(KEV_API_URL)
    if not data or "vulnerabilities" not in data:
        return {}
    kev = {}
    for item in data["vulnerabilities"]:
        cve_id = item.get("cveID", "")
        if cve_id:
            kev[cve_id] = {
                "vendor_project": item.get("vendorProject", ""),
                "product": item.get("product", ""),
                "vulnerability_name": item.get("vulnerabilityName", ""),
                "date_added": item.get("dateAdded", ""),
                "short_description": item.get("shortDescription", ""),
                "required_action": item.get("requiredAction", ""),
                "due_date": item.get("dueDate", ""),
                "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse", ""),
            }
    logger.info(f"[CVE] CISA KEV catalog: {len(kev)} entries")
    return kev


def fetch_github_advisories(
    ecosystem: str = "pip",
    severity: str = "high",
    after: datetime = None,
    limit: int = 100,
) -> list[dict]:
    """
    Fetch GitHub Security Advisories for a given ecosystem.
    ecosystems: pip, npm, go, rubygems, maven, nuget, cargo
    """
    if after is None:
        after = datetime.now(timezone.utc) - timedelta(days=30)
    after_str = after.strftime("%Y-%m-%dT%H:%M:%SZ")
    url = (
        f"{GH_ADVISORIES_URL}?ecosystem={ecosystem}"
        f"&severity={severity}&affects_modified_since={after_str}"
        f"&per_page={min(limit, 100)}"
    )
    data = _fetch_json(url, headers={"Accept": "application/vnd.github+json"})
    if not data:
        return []
    return [
        {
            "ghsa_id": adv.get("ghsa_id", ""),
            "cve_id": adv.get("culnerabilities", [{}])[0].get("cve_id", ""),
            "summary": adv.get("description", "")[:300],
            "severity": adv.get("severity", ""),
            "published": adv.get("published_at", ""),
            "html_url": adv.get("html_url", ""),
            "identifiers": [i.get("value") for i in adv.get("identifiers", [])],
        }
        for adv in data
        if adv.get("ghsa_id")
    ]


# ── Parsers ────────────────────────────────────────────────────────────────

def _parse_nvd_response(data: dict) -> Optional[dict]:
    try:
        vuln = data["vulnerabilities"][0]["cve"]
        desc = next(
            (d["value"] for d in vuln.get("descriptions", []) if d.get("lang") == "en"),
            ""
        )
        cvss = vuln.get("metrics", {}).get("cvssMetricV31", [{}])
        base_score = cvss[0]["cvssData"]["baseScore"] if cvss else 0
        base_severity = cvss[0]["cvssData"]["baseSeverity"].lower() if cvss else "medium"
        vector = cvss[0]["cvssData"].get("vectorString", "") if cvss else ""

        cwe_list = []
        for w in vuln.get("weaknesses", []):
            for d in w.get("description", []):
                if d.get("lang") == "en" and d["value"].startswith("CWE"):
                    cwe_list.append({"id": d["value"], "name": d["value"]})

        return {
            "cve_id": vuln.get("id", ""),
            "description": desc,
            "base_score": base_score,
            "base_severity": base_severity,
            "cvss_vector": vector,
            "cwe": cwe_list,
            "published": vuln.get("published", ""),
            "modified": vuln.get("lastModified", ""),
            "references": [r.get("url") for r in vuln.get("references", [])[:5]],
        }
    except (KeyError, IndexError):
        return None


def _parse_circl_response(data: dict) -> Optional[dict]:
    try:
        cvss_data = data.get("cvss", {})
        if isinstance(cvss_data, str):
            base_score = float(cvss_data)
            base_severity = "medium"
        else:
            base_score = float(cvss_data.get("base_score", 0))
            base_severity = cvss_data.get("base_severity", "medium").lower()

        cwe_list = []
        for cwe in data.get("cwe", [] or []):
            if cwe and cwe.startswith("CWE"):
                cwe_list.append({"id": cwe, "name": cwe})

        return {
            "cve_id": data.get("id", ""),
            "description": data.get("summary", ""),
            "base_score": base_score,
            "base_severity": base_severity,
            "cvss_vector": "",
            "cwe": cwe_list,
            "published": data.get("Published", ""),
            "modified": data.get("Modified", ""),
            "references": [],
        }
    except (ValueError, KeyError):
        return None


# ── CVE DB Storage ──────────────────────────────────────────────────────────

def init_cve_db(db_path: str = SENTINEL_DB) -> None:
    """Ensure the CVE table exists in Sentinel DB."""
    conn = sqlite3.connect(db_path, timeout=10)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS cve_enrichments (
            cve_id TEXT PRIMARY KEY,
            description TEXT,
            base_score REAL DEFAULT 0,
            base_severity TEXT DEFAULT 'medium',
            cvss_vector TEXT DEFAULT '',
            cwe_json TEXT DEFAULT '[]',
            kev_entry_json TEXT DEFAULT '',
            github_advisory_json TEXT DEFAULT '',
            references_json TEXT DEFAULT '[]',
            published_at TEXT,
            modified_at TEXT,
            threat_score INTEGER DEFAULT 0,
            threat_severity TEXT DEFAULT 'medium',
            enriched_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()


def upsert_cve(cve_id: str, data: dict, db_path: str = SENTINEL_DB) -> None:
    conn = sqlite3.connect(db_path, timeout=10)
    cur = conn.cursor()
    # Compute threat score
    score = data.get("base_score", 0)
    sev = data.get("base_severity", "medium").lower()
    if score >= 9.0 or sev == "critical":
        threat_score, threat_severity = 90, "critical"
    elif score >= 7.0 or sev == "high":
        threat_score, threat_severity = 70, "high"
    elif score >= 4.0 or sev == "medium":
        threat_score, threat_severity = 40, "medium"
    else:
        threat_score, threat_severity = 20, "low"

    cur.execute("""
        INSERT OR REPLACE INTO cve_enrichments
        (cve_id, description, base_score, base_severity, cvss_vector,
         cwe_json, references_json, published_at, modified_at, threat_score, threat_severity)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        cve_id,
        data.get("description", ""),
        score,
        sev,
        data.get("cvss_vector", ""),
        json.dumps(data.get("cwe", [])),
        json.dumps(data.get("references", [])),
        data.get("published", ""),
        data.get("modified", ""),
        threat_score,
        threat_severity,
    ))
    conn.commit()
    conn.close()


def get_cve(cve_id: str, db_path: str = SENTINEL_DB) -> Optional[dict]:
    conn = sqlite3.connect(db_path, timeout=5)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM cve_enrichments WHERE cve_id = ?", (cve_id,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def get_top_cves(
    db_path: str = SENTINEL_DB,
    limit: int = 20,
    since_days: int = 30,
) -> list[dict]:
    """Get highest-threat CVEs from the local cache."""
    conn = sqlite3.connect(db_path, timeout=5)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=since_days)).isoformat()
    cur.execute("""
        SELECT * FROM cve_enrichments
        WHERE published_at >= ?
        ORDER BY threat_score DESC, base_score DESC
        LIMIT ?
    """, (cutoff, limit))
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── Background Sync ────────────────────────────────────────────────────────

_kev_cache: Optional[dict[str, dict]] = None
_kev_fetched_at: Optional[datetime] = None
_kev_lock = threading.Lock()


def get_kev() -> dict[str, dict]:
    """Get CISA KEV catalog, cached for 1 hour."""
    global _kev_cache, _kev_fetched_at
    with _kev_lock:
        if _kev_cache is None or (
            _kev_fetched_at and
            (datetime.now(timezone.utc) - _kev_fetched_at).total_seconds() > 3600
        ):
            _kev_cache = fetch_cisa_kev()
            _kev_fetched_at = datetime.now(timezone.utc)
        return _kev_cache or {}


def enrich_cve(cve_id: str, db_path: str = SENTINEL_DB) -> Optional[dict]:
    """
    Fetch + store a CVE's full enrichment data.
    Returns the enriched record or None if not found.
    """
    init_cve_db(db_path)
    existing = get_cve(cve_id, db_path)
    if existing:
        return existing

    data = fetch_nvd_cve(cve_id)
    if not data:
        return None

    # Check KEV status
    kev = get_kev()
    kev_entry = kev.get(cve_id, {})
    if kev_entry:
        data["kev"] = kev_entry
        data["threat_score"] = 95  # KEV = actively exploited = highest priority

    upsert_cve(cve_id, data, db_path)
    return get_cve(cve_id, db_path)


def sync_recent_cves(
    db_path: str = SENTINEL_DB,
    days: int = 30,
    max_results: int = 50,
) -> dict:
    """
    Sync recent high/critical CVEs from NVD into local cache.
    Called periodically to keep CVE data fresh.
    """
    init_cve_db(db_path)
    if not NVD_API_KEY:
        logger.info("[CVE Sync] NVD_API_KEY not set — skipping bulk sync")
        return {"synced": 0, "reason": "no_api_key"}

    kev = get_kev()
    # NVD doesn't have a "recent CVEs" endpoint without API key
    # Use GHSA as a proxy for recent high-severity CVEs
    synced = 0
    ecosystems = ["pip", "npm", "go", "cargo"]
    for eco in ecosystems:
        advisories = fetch_github_advisories(ecosystem=eco, severity="high", limit=max_results)
        for adv in advisories:
            cve_id = ""
            for ident in adv.get("identifiers", []):
                if ident.startswith("CVE-"):
                    cve_id = ident
                    break
            if not cve_id:
                continue
            existing = get_cve(cve_id, db_path)
            if existing:
                continue
            time.sleep(0.5)  # Rate limit protection
            data = fetch_nvd_cve(cve_id)
            if data:
                upsert_cve(cve_id, data, db_path)
                synced += 1

    return {"synced": synced, "ecosystems": ecosystems}


# ── CLI ────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO)

    if len(sys.argv) > 1 and sys.argv[1] == "sync":
        print("[CVE] Starting bulk sync...")
        r = sync_recent_cves(days=30)
        print(f"[CVE] Synced {r['synced']} CVEs")
    elif len(sys.argv) > 1:
        cve_id = sys.argv[1]
        print(f"[CVE] Enriching {cve_id}...")
        result = enrich_cve(cve_id)
        if result:
            print(f"  Score: {result['base_score']} ({result['base_severity']})")
            print(f"  Threat: {result['threat_score']}/100 ({result['threat_severity']})")
            print(f"  CWE: {[c['id'] for c in json.loads(result['cwe_json'] or '[]')]}")
        else:
            print(f"  Not found")
    else:
        print("[CVE] CISA KEV entries:", len(get_kev()))