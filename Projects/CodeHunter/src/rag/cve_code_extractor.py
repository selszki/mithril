#!/usr/bin/env python3
"""
CVECodeExtractor — Downloads CVE/GHSA records and extracts real vulnerable+patched
code patterns from references (GitHub commits, pull requests, diff URLs).
Without code patterns, CodeHunter is just text search. With them, researchers can paste
their own code and find "this exact pattern appeared in CVE-2021-44228".

Sources checked:
  1. GitHub Security Advisory (GHSA) — contains references with commit SHAs
  2. NVD CVE descriptions — often link to GitHub commits
  3. OSV (Open Source Vulnerabilities) — structured references + affected versions

Usage:
  python3 cve_code_extractor.py CVE-2021-44228 --lang python
  python3 cve_code_extractor.py --batch ./cve_list.txt --lang python
"""

import os, re, json, base64, time, argparse, hashlib
from datetime import datetime, timezone
from typing import Optional, Literal
from dataclasses import dataclass, field

GITHUB_API = "https://api.github.com"
GHSA_API = "https://api.github.com/advisories"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API = "https://api.osv.dev/v1"

_session = None

def _session():
    global _session
    if _session is None:
        import requests
        _session = requests.Session()
        _session.headers.update({
            "Accept": "application/vnd.github+json",
            "User-Agent": "CodeHunter-CVE-Extractor/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        token = os.environ.get("GITHUB_TOKEN", "")
        if token:
            _session.headers["Authorization"] = f"Bearer {token}"
    return _session

# ── Dataclasses ──────────────────────────────────────────────────────────────────

@dataclass
class CodePattern:
    cve_id: str
    cwe_id: Optional[str]
    is_vulnerable: bool  # True=vulnerable, False=patched
    language: str
    code: str
    source_url: str
    source_type: str     # github_commit | github_pr | ghsa_ref | osv_ref | nvd_ref
    commit_sha: Optional[str] = None
    repo: Optional[str] = None
    file_path: Optional[str] = None
    framework: Optional[str] = None
    package: Optional[str] = None
    ecosystem: Optional[str] = None
    description: Optional[str] = None
    extracted_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

@dataclass
class CVEWithCode:
    cve_id: str
    title: str
    description: str
    severity: str
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    cwe_id: Optional[str]
    language: Optional[str]
    ecosystem: Optional[str]
    published_date: Optional[str]
    patterns: list = field(default_factory=list)
    raw_refs: list = field(default_factory=list)

# ── GitHub helpers ─────────────────────────────────────────────────────────────────

def fetch_ghsa(cve_id: str) -> Optional[dict]:
    try:
        s = _session()
        # Try GHSA directly
        resp = s.get(f"{GHSA_API}/{cve_id}", timeout=15)
        if resp.status_code == 200:
            return resp.json()
        # Search by CVE ID
        resp = s.get(GHSA_API, params={"cve_id": cve_id, "per_page": 5}, timeout=15)
        if resp.status_code == 200:
            results = resp.json()
            if results:
                return results[0]
    except Exception:
        pass
    return None

def fetch_github_diff(sha: str, repo: str) -> Optional[str]:
    """Fetch raw diff for a commit."""
    try:
        s = _session()
        resp = s.get(f"{GITHUB_API}/repos/{repo}/commits/{sha}", timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            return data.get("files", [])
    except Exception:
        pass
    return None

def fetch_github_file_at_commit(repo: str, path: str, sha: str) -> Optional[str]:
    try:
        s = _session()
        resp = s.get(f"{GITHUB_API}/repos/{repo}/contents/{path}", params={"ref": sha}, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            if "content" in data:
                return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
    except Exception:
        pass
    return None

def fetch_github_diff_url(url: str) -> Optional[str]:
    if "/commit/" in url and not url.endswith(".diff") and not url.endswith(".patch"):
        url = url + ".diff"
    try:
        s = _session()
        resp = s.get(url, timeout=20)
        if resp.status_code == 200 and ("diff --git" in resp.text or "@@" in resp.text):
            return resp.text
    except Exception:
        pass
    return None

def fetch_github_pr(owner: str, repo: str, pr_num: int) -> Optional[dict]:
    try:
        s = _session()
        resp = s.get(f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_num}", timeout=15)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None

# ── Code extraction ─────────────────────────────────────────────────────────────────

LANG_MAP = {
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".jsx": "javascript", ".tsx": "typescript", ".go": "go",
    ".java": "java", ".rb": "ruby", ".rs": "rust", ".c": "c",
    ".cpp": "cpp", ".cs": "csharp", ".php": "php", ".swift": "swift",
    ".kt": "kotlin", ".scala": "scala", ".sh": "bash",
}

def detect_language(code: str, file_path: str = "") -> str:
    ext = os.path.splitext(file_path)[1].lower()
    if ext in LANG_MAP:
        return LANG_MAP[ext]
    cl = code.lower()
    if "def " in code and "):" in code: return "python"
    if "function " in code or "const " in code: return "javascript"
    if "func " in code and "package " in code: return "go"
    if "public class" in code: return "java"
    if "#!/bin/bash" in code: return "bash"
    if "<?php" in code: return "php"
    if "fn main()" in code: return "rust"
    return "unknown"

def extract_code_from_diff(diff: str) -> tuple:
    """Parse git diff into (vulnerable_lines, patched_lines)."""
    vuln_lines, patch_lines = [], []
    for line in diff.split("\n"):
        if line.startswith("-") and not line.startswith("---"):
            vuln_lines.append(line[1:])
        elif line.startswith("+") and not line.startswith("+++"):
            patch_lines.append(line[1:])
    return "\n".join(vuln_lines).strip() or None, "\n".join(patch_lines).strip() or None

def extract_code_from_commit_or_pr(url: str, cve_id: str, cwe_id: Optional[str], lang_hint: str) -> list:
    patterns = []
    m_commit = re.search(r"github\.com/([^/]+)/([^/]+)/commit/([a-f0-9]{6,40})", url)
    m_pr = re.search(r"github\.com/([^/]+)/([^/]+)/pull/(\d+)", url)

    if m_commit:
        owner, repo, sha = m_commit.group(1), m_commit.group(2), m_commit.group(3)
        diff = fetch_github_diff_url(url)
        if diff:
            vuln, patch = extract_code_from_diff(diff)
            files = fetch_github_diff(sha, f"{owner}/{repo}")
            fp = files[0].get("filename", "") if files else ""
            lang = detect_language(vuln or patch or "", fp)
            if vuln:
                patterns.append(CodePattern(cve_id=cve_id, cwe_id=cwe_id, is_vulnerable=True,
                    language=lang, code=vuln, source_url=url, source_type="github_commit",
                    commit_sha=sha, repo=f"{owner}/{repo}", file_path=fp))
            if patch:
                patterns.append(CodePattern(cve_id=cve_id, cwe_id=cwe_id, is_vulnerable=False,
                    language=lang, code=patch, source_url=url, source_type="github_commit",
                    commit_sha=sha, repo=f"{owner}/{repo}", file_path=fp))
    elif m_pr:
        owner, repo, pr_num = m_pr.group(1), m_pr.group(2), int(m_pr.group(3))
        pr = fetch_github_pr(owner, repo, pr_num)
        if pr:
            diff_url = pr.get("diff_url", "")
            if diff_url:
                diff = fetch_github_diff_url(diff_url)
                if diff:
                    vuln, patch = extract_code_from_diff(diff)
                    lang = lang_hint or "unknown"
                    if vuln:
                        patterns.append(CodePattern(cve_id=cve_id, cwe_id=cwe_id, is_vulnerable=True,
                            language=lang, code=vuln, source_url=url, source_type="github_pr",
                            repo=f"{owner}/{repo}", description=f"PR #{pr_num}: {pr.get('title','')}"))
                    if patch:
                        patterns.append(CodePattern(cve_id=cve_id, cwe_id=cwe_id, is_vulnerable=False,
                            language=lang, code=patch, source_url=url, source_type="github_pr",
                            repo=f"{owner}/{repo}", description=f"PR #{pr_num}: {pr.get('title','')}"))
    return patterns

# ── NVD ─────────────────────────────────────────────────────────────────────────

def fetch_nvd_cve(cve_id: str) -> Optional[dict]:
    try:
        s = _session()
        resp = s.get(NVD_API, params={"cveId": cve_id, "resultsPerPage": 1}, timeout=20)
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                return vulns[0]
    except Exception:
        pass
    return None

def extract_github_urls(nvd_cve: dict) -> list:
    urls = []
    refs = nvd_cve.get("cve", {}).get("references", {}).get("reference_data", [])
    for ref in refs:
        url = ref.get("url", "")
        if "github.com" in url and ("commit" in url or "pull" in url):
            urls.append(url)
    return urls

# ── OSV ─────────────────────────────────────────────────────────────────────────

def fetch_osv(cve_id: str) -> Optional[dict]:
    try:
        s = _session()
        resp = s.get(f"{OSV_API}/query", params={"cve.id": cve_id}, timeout=15)
        if resp.status_code == 200:
            results = resp.json().get("vulns", [])
            if results:
                return results[0]
    except Exception:
        pass
    return None

# ── Main ─────────────────────────────────────────────────────────────────────────

def extract_cwe(text: str) -> Optional[str]:
    m = re.search(r"CWE-(\d+)", text)
    return f"CWE-{m.group(1)}" if m else None

def extract_for_cve(cve_id: str, lang_hint: str = "") -> CVEWithCode:
    print(f"[*] Extracting code for {cve_id}...")
    result = CVEWithCode(
        cve_id=cve_id, title="", description="", severity="MEDIUM",
        cvss_score=None, cvss_vector=None, cwe_id=None,
        language=lang_hint or None, ecosystem=None, published_date=None,
        patterns=[], raw_refs=[],
    )

    # 1. GHSA
    ghsa = fetch_ghsa(cve_id)
    if ghsa:
        result.title = ghsa.get("html_url", "")
        result.description = ghsa.get("description", "")
        result.ecosystem = ghsa.get("ecosystem", "")
        result.cwe_id = ghsa.get("cwe_id") or extract_cwe(result.description)
        sev = ghsa.get("severity", "").upper()
        if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            result.severity = sev
        for ref in ghsa.get("references", []):
            url = ref.get("url", "")
            result.raw_refs.append(url)
            result.patterns.extend(extract_code_from_commit_or_pr(url, cve_id, result.cwe_id, lang_hint))

    # 2. NVD
    nvd = fetch_nvd_cve(cve_id)
    if nvd:
        cve_data = nvd.get("cve", {})
        result.description = result.description or cve_data.get("description", [{}])[0].get("value", "")
        result.cwe_id = result.cwe_id or extract_cwe(result.description)
        metrics = cve_data.get("metrics", {}).get("cvssMetricV31", [{}])
        if metrics:
            cvss = metrics[0].get("cvssData", {})
            result.cvss_score = cvss.get("baseScore")
            result.cvss_vector = cvss.get("vectorString")
            result.severity = cvss.get("baseSeverity", result.severity)
        for url in extract_github_urls(nvd):
            result.raw_refs.append(url)
            result.patterns.extend(extract_code_from_commit_or_pr(url, cve_id, result.cwe_id, lang_hint))

    # 3. OSV
    osv = fetch_osv(cve_id)
    if osv:
        result.description = result.description or osv.get("summary", "")
        if not result.ecosystem:
            result.ecosystem = osv.get("affected", [{}])[0].get("package", {}).get("ecosystem")

    # Deduplicate patterns by code hash
    seen, unique = set(), []
    for p in result.patterns:
        h = hashlib.md5(p.code.encode(), usedforsecurity=False).hexdigest()[:16]
        if h not in seen:
            seen.add(h)
            unique.append(p)
    result.patterns = unique

    print(f"    → {len(result.patterns)} unique code patterns")
    return result

# ── Batch CLI ─────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cve", nargs="?", help="CVE ID (e.g. CVE-2021-44228)")
    ap.add_argument("--lang", "--language", dest="lang", default="", help="Language hint (python, javascript, etc.)")
    ap.add_argument("--batch", help="File with one CVE per line")
    ap.add_argument("--output", "-o", default="", help="Output JSON file")
    args = ap.parse_args()

    results = []
    cves = []
    if args.batch:
        cves = [l.strip() for l in open(args.batch) if l.strip()]
    elif args.cve:
        cves = [args.cve]
    else:
        print("Provide a CVE ID or --batch file")
        return

    for cve in cves:
        try:
            r = extract_for_cve(cve, args.lang)
            results.append({
                "cve_id": r.cve_id, "title": r.title, "description": r.description,
                "severity": r.severity, "cvss_score": r.cvss_score,
                "cvss_vector": r.cvss_vector, "cwe_id": r.cwe_id,
                "ecosystem": r.ecosystem, "patterns": [
                    {"code": p.code, "language": p.language, "is_vulnerable": p.is_vulnerable,
                     "source_url": p.source_url, "source_type": p.source_type,
                     "repo": p.repo, "description": p.description}
                    for p in r.patterns
                ],
            })
            time.sleep(0.5)  # Rate limit
        except Exception as e:
            print(f"    [!] Error: {e}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"[+] Written {len(results)} records to {args.output}")
    else:
        print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
