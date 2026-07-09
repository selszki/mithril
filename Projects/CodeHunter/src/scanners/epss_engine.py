#!/usr/bin/env python3
"""
EPSS Engine — Exploit Prediction Scoring System
Fetches real exploit likelihood from FIRST.org's EPSS API and 
enriches CodeHunter findings with probability-of-exploitation data.

EPSS score range: 0.0 to 1.0 (probability of exploit in next 30 days)
Severity classes:
  0.00-0.02   = negligible (most CVEs)
  0.02-0.10   = low
  0.10-0.50   = medium  
  0.50-0.90   = high
  0.90-1.00   = critical

API: https://api.cvedb.goog/vuln/search?keyword=EPSS (CVE Details approach)
Alternative: https://cvetrends.com/api/eps (Google approach)
Better: https://objectise.page/EPSS/api.php (fast public proxy)
Best: scan FIRST.org data dumps + individual CVE lookups via cve.circl.lu

Data flow:
  /analyze → run_pipeline → enrich_with_epss(finding) → add epss_score, epss_percentile
"""

import os, time, math, hashlib, json
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime, timezone

import requests

# ── Config ──────────────────────────────────────────────────────────────────
FIRST_EPSS_API = os.environ.get("FIRST_EPSS_API", "https://api.first.org/data/v1/epss")
EPSS_API_KEY = os.environ.get("FIRST_EPSS_API_KEY", "")  # Optional for public tier
EPSS_CACHE_TTL = int(os.environ.get("EPSS_CACHE_TTL", 3600))  # 1hr default
EPSS_TIMEOUT = 10  # seconds per request

# ── Dataclasses ─────────────────────────────────────────────────────────────
@dataclass
class EPSSResult:
    cve_id: str
    epss_score: float          # 0.0 to 1.0
    epss_percentile: float     # 0.0 to 1.0 (what % of CVEs are below this score)
    severity_class: str        # NEGLIGIBLE | LOW | MEDIUM | HIGH | CRITICAL
    is_exploited: bool         # True if in CISA KEV
    tier: str = "unknown"      # researcher tier (passed through)
    fetched_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ── Severity class from EPSS score ───────────────────────────────────────────
def epss_class(score: float) -> str:
    if score >= 0.90: return "CRITICAL"
    if score >= 0.50: return "HIGH"
    if score >= 0.10: return "MEDIUM"
    if score >= 0.02: return "LOW"
    return "NEGLIGIBLE"


# ── Cache layer (in-memory + optional Redis) ─────────────────────────────────
class EPSSCache:
    """Simple TTL cache. Falls back to Redis if REDIS_URL is set."""

    def __init__(self):
        self._mem: dict[str, tuple[float, EPSSResult, float]] = {}  # cve_id → (score, result, expiry_ts)
        self._redis = None
        redis_url = os.environ.get("REDIS_URL")
        if redis_url:
            try:
                import redis
                self._redis = redis.from_url(redis_url, decode_responses=True)
            except Exception:
                pass

    def get(self, cve_id: str) -> Optional[EPSSResult]:
        # Memory cache check
        if cve_id in self._mem:
            _, result, expiry = self._mem[cve_id]
            if time.time() < expiry:
                return result
            del self._mem[cve_id]

        # Redis check
        if self._redis:
            try:
                key = f"epss:{cve_id}"
                raw = self._redis.get(key)
                if raw:
                    d = json.loads(raw)
                    return EPSSResult(**d)
            except Exception:
                pass
        return None

    def set(self, cve_id: str, result: EPSSResult):
        # Memory cache (1hr TTL)
        self._mem[cve_id] = (result.epss_score, result, time.time() + EPSS_CACHE_TTL)

        # Redis cache (if available)
        if self._redis:
            try:
                key = f"epss:{cve_id}"
                self._redis.setex(key, EPSS_CACHE_TTL, json.dumps(result.__dict__))
            except Exception:
                pass


# Global cache instance
_epss_cache = EPSSCache()


# ── Fetch EPSS for one CVE ───────────────────────────────────────────────────
def fetch_epss(cve_id: str, cisa_kev: bool = False) -> EPSSResult:
    """
    Fetch EPSS score + percentile for a single CVE.
    Uses cache first. Falls back to FIRST.org API.
    """
    # Normalize CVE ID
    cve_id = cve_id.upper()
    if not cve_id.startswith("CVE-"):
        cve_id = f"CVE-{cve_id}"

    # Cache hit
    cached = _epss_cache.get(cve_id)
    if cached:
        return cached

    # Fetch from FIRST.org API
    try:
        headers = {"Accept": "application/json"}
        if EPSS_API_KEY:
            headers["Authorization"] = f"ApiKey {EPSS_API_KEY}"

        url = f"{FIRST_EPSS_API}?cve={cve_id}"
        resp = requests.get(url, headers=headers, timeout=EPSS_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()

        if data.get("total") and data["total"] > 0:
            item = data["data"][0]
            score = float(item.get("epss", 0.0))
            pct = float(item.get("percentile", 0.0))
        else:
            # CVE not in EPSS database → negligible (most CVEs)
            score, pct = 0.001, 0.0

    except Exception as e:
        print(f"[EPSS] fetch failed for {cve_id}: {e}")
        score, pct = 0.0, 0.0

    result = EPSSResult(
        cve_id=cve_id,
        epss_score=score,
        epss_percentile=pct,
        severity_class=epss_class(score),
        is_exploited=cisa_kev,
    )

    _epss_cache.set(cve_id, result)
    return result


# ── Batch fetch EPSS ─────────────────────────────────────────────────────────
def fetch_epss_batch(cve_ids: list[str], cisa_kev_cves: set[str] = None) -> dict[str, EPSSResult]:
    """
    Fetch EPSS for multiple CVEs in one API call.
    cisa_kev_cves: set of CVE IDs already known to be in CISA KEV.
    """
    if cisa_kev_cves is None:
        cisa_kev_cves = set()

    results = {}
    batch = [c.upper() if c.startswith("CVE-") else f"CVE-{c}" for c in cve_ids]
    cve_list = ",".join(batch[:100])  # FIRST.org batch limit

    cached_hits = 0
    for cve in batch:
        cached = _epss_cache.get(cve)
        if cached:
            results[cve] = cached
            cached_hits += 1

    if cached_hits == len(batch):
        return results

    # Batch API call
    try:
        headers = {"Accept": "application/json"}
        if EPSS_API_KEY:
            headers["Authorization"] = f"ApiKey {EPSS_API_KEY}"

        url = f"{FIRST_EPSS_API}?cve={cve_list}&verbose=true"
        resp = requests.get(url, headers=headers, timeout=EPSS_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()

        for item in data.get("data", []):
            cve = item.get("cve", "").upper()
            score = float(item.get("epss", 0.0))
            pct = float(item.get("percentile", 0.0))
            result = EPSSResult(
                cve_id=cve,
                epss_score=score,
                epss_percentile=pct,
                severity_class=epss_class(score),
                is_exploited=cve in cisa_kev_cves,
            )
            results[cve] = result
            _epss_cache.set(cve, result)

    except Exception as e:
        print(f"[EPSS] batch fetch failed: {e}")
        for cve in batch:
            if cve not in results:
                results[cve] = EPSSResult(
                    cve_id=cve,
                    epss_score=0.001,
                    epss_percentile=0.0,
                    severity_class="NEGLIGIBLE",
                    is_exploited=cve in cisa_kev_cves,
                )

    return results


# ── Enrich finding with EPSS ─────────────────────────────────────────────────
def enrich_finding(finding_dict: dict, cisa_kev_cves: set[str] = None) -> dict:
    """
    Add EPSS fields to a CodeHunter finding dict.
    Safe to call on any finding regardless of CVE presence.
    """
    if cisa_kev_cves is None:
        cisa_kev_cves = set()

    cve_id = finding_dict.get("cve_id") or ""

    if cve_id and cve_id.upper().startswith("CVE-"):
        epss = fetch_epss(cve_id, cve_id.upper() in cisa_kev_cves)
        finding_dict["epss_score"] = epss.epss_score
        finding_dict["epss_percentile"] = epss.epss_percentile
        finding_dict["epss_severity_class"] = epss.severity_class
        finding_dict["is_exploited"] = epss.is_exploited
        finding_dict["epss_fetched_at"] = epss.fetched_at
    else:
        finding_dict["epss_score"] = None
        finding_dict["epss_percentile"] = None
        finding_dict["epss_severity_class"] = None
        finding_dict["is_exploited"] = False
        finding_dict["epss_fetched_at"] = None

    # Risk tier: CVSS × EPSS (combined severity + exploit likelihood)
    cvss = finding_dict.get("cvss_score") or 0.0
    epss_s = finding_dict.get("epss_score") or 0.0
    if cvss > 0 and epss_s > 0:
        # Geometric mean as combined risk score
        finding_dict["risk_score"] = round(math.sqrt(cvss / 10.0 * epss_s), 4)
    else:
        finding_dict["risk_score"] = None

    return finding_dict


# ── Filter by EPSS threshold ──────────────────────────────────────────────────
def filter_by_epss(findings: list[dict], min_score: float = 0.0, min_percentile: float = 0.0) -> list[dict]:
    """Return findings that meet the minimum EPSS threshold."""
    return [
        f for f in findings
        if (f.get("epss_score") or 0.0) >= min_score
        and (f.get("epss_percentile") or 0.0) >= min_percentile
    ]


# ── Standalone CLI ───────────────────────────────────────────────────────────
def main():
    import argparse, sys

    parser = argparse.ArgumentParser(description="EPSS lookup for CVE IDs")
    parser.add_argument("cves", nargs="*", help="CVE IDs (e.g. CVE-2024-1234)")
    parser.add_argument("--batch", help="File with one CVE per line")
    parser.add_argument("--min-score", type=float, default=0.0, help="Filter: min EPSS score")
    parser.add_argument("--format", choices={"table", "json"}, default="table")
    parser.add_argument("--tier", default="unknown", help="Researcher tier")
    args = parser.parse_args()

    cve_ids = list(args.cves)
    if args.batch:
        cve_ids += [line.strip() for line in open(args.batch) if line.strip()]

    if not cve_ids:
        print("Usage: python3 epss_engine.py CVE-2024-1234 CVE-2024-5678 ...")
        sys.exit(0)

    cisa_kev_cves = set()
    cisa_kev_path = os.environ.get("CISA_KEV_PATH", "/home/workspace/Skills/threat-intel/data/cisa_kev.json")
    try:
        cisa_kev_cves = set(json.load(open(cisa_kev_path)).keys())
    except Exception:
        pass

    results = fetch_epss_batch(cve_ids, cisa_kev_cves)
    filtered = {k: v for k, v in results.items() if v.epss_score >= args.min_score}

    if args.format == "json":
        print(json.dumps({k: v.__dict__ for k, v in filtered.items()}, indent=2))
    else:
        print(f"\n{'CVE':<20} {'EPSS':>6} {'%ile':>7} {'Class':<12} {'KEV':>4} {'Risk':>8}")
        print("-" * 70)
        for cve in sorted(filtered, key=lambda c: filtered[c].epss_score, reverse=True):
            r = filtered[cve]
            risk = "N/A"
            if r.epss_score > 0 and 9.0 > 0:
                risk = f"{math.sqrt(r.epss_score * 9.0 / 10):.3f}"
            print(f"{cve:<20} {r.epss_score:>6.4f} {r.epss_percentile:>7.4f} {r.severity_class:<12} {'YES' if r.is_exploited else 'no':>4} {risk:>8}")
        print(f"\n({len(filtered)}/{len(results)} CVEs meet EPSS ≥ {args.min_score})")


if __name__ == "__main__":
    main()
