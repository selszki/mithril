#!/usr/bin/env python3
"""
Nuclei Scanner — runs nuclei templates against a target URL
to detect web vulnerabilities. Integrates with the CodeHunter
scanner pipeline as a remote scanner.
"""

import json, subprocess, os, re, tempfile
from typing import Optional

def nuclei_scan(target: str, tags: Optional[list[str]] = None, severity: Optional[list[str]] = None, rate: int = 50, timeout: int = 300, custom_template: Optional[str] = None) -> list[dict]:
    """Run nuclei against target URL, return normalized findings."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_file = os.path.join(tmpdir, "nuclei_results.json")
        cmd = ["nuclei", "-u", target, "-json", "-o", output_file, "-rate", str(rate), "-timeout", str(timeout // 60), "-silent", "-disable-update-check"]
        if severity: cmd += ["-severity", ",".join(severity)]
        if tags: cmd += ["-tags", ",".join(tags)]
        if custom_template: cmd += ["-t", custom_template]
        try: result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
        except FileNotFoundError: return [{"scanner_source": "nuclei", "title": "Nuclei not installed", "severity": "INFO", "description": "Install: https://github.com/projectdiscovery/nuclei"}]
        except subprocess.TimeoutExpired: return [{"scanner_source": "nuclei", "title": "Scan timeout", "severity": "INFO", "description": f"Timeout after {timeout}s"}]
        findings = []
        if os.path.exists(output_file):
            for line in open(output_file):
                try: findings.append(_normalize(json.loads(line.strip())))
                except: continue
        if not findings and result.stdout:
            for line in result.stdout.strip().split("\n"):
                if line.strip().startswith("{"):
                    try: findings.append(_normalize(json.loads(line)))
                    except: continue
        return findings

def _normalize(r: dict) -> dict:
    info = r.get("info", {})
    sev_map = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO", "informational": "INFO"}
    sev = sev_map.get(str(r.get("severity", "")).lower(), "MEDIUM")
    tid = r.get("template-id", info.get("name", ""))
    cve = re.search(r"CVE-\d{4}-\d+", tid).group(0) if re.search(r"CVE-\d{4}-\d+", tid) else None
    return {"scanner_source": "nuclei", "title": f"[Nuclei] {info.get('name', tid)}", "severity": sev, "cve_id": cve,
            "description": info.get("description", r.get("matched-line", "")), "matched_at": r.get("matched-at", ""),
            "template": r.get("template", ""), "matched_line": r.get("matched-line", ""),
            "cvss_score": _cve_cvss(cve) if cve else None, "confidence": "HIGH" if sev in ("CRITICAL", "HIGH") else "MEDIUM"}

def _cve_cvss(cve_id: str) -> Optional[float]:
    cache_file = os.path.expanduser("~/.cache/codehunter/cve_cvss.json")
    try:
        os.makedirs(os.path.dirname(cache_file), exist_ok=True)
        if os.path.exists(cache_file) and cve_id in json.load(open(cache_file)): return json.load(open(cache_file))[cve_id]
    except: pass
    try:
        import requests
        r = requests.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}", headers={"Accept": "application/json"}, timeout=10)
        if r.status_code == 200:
            score = (r.json().get("vulnerabilities", [{}])[0].get("cve", {}).get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData", {}).get("baseScore"))
            if score:
                try:
                    c = json.load(open(cache_file)) if os.path.exists(cache_file) else {}
                    c[cve_id] = score; json.dump(c, open(cache_file, "w"))
                except: pass
                return score
    except: pass
    return None

def check_installed() -> bool:
    try: return subprocess.run(["nuclei", "-version"], capture_output=True).returncode == 0
    except FileNotFoundError: return False

if __name__ == "__main__":
    import sys
    print(f"Nuclei installed: {check_installed()}")
    if len(sys.argv) < 2:
        print("Usage: nuclei_scanner.py <target_url> [tag1,tag2,...]")
    else:
        target, tags = sys.argv[1], sys.argv[2].split(",") if len(sys.argv) > 2 else ["sqli", "xss", "ssrf", "lfi"]
        findings = nuclei_scan(target, tags=tags, severity=["critical", "high", "medium"])
        for f in findings: print(f"  [{f['severity']}] {f['title']} @ {f.get('matched_at', 'N/A')}")
