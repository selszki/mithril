#!/usr/bin/env python3
"""
Semgrep Rules Generator — CodeHunter
Scans community findings + CVE descriptions → generates, validates, and
deploys Semgrep rules to a git rules directory or the running scanner pipeline.

Usage:
  python3 auto_rule_gen.py                    # demo with sample data
  python3 auto_rule_gen.py --cve-list data/cves.json
  python3 auto_rule_gen.py --findings data/community_findings.json
  python3 auto_rule_gen.py --watch            # continuous mode
"""

import os, json, sys, time, hashlib
import sys as _sys
_sys.path.insert(0, str(__file__).rsplit("/scanners/", 1)[0])
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional

# Import from codebase
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from .canonical import CWE_MAP
from .semgrep_rule_gen import generate_from_finding, generate_from_cve, validate_rule

RULES_DIR = Path(os.getenv("RULES_DIR", "data/semgrep_rules"))
COMMUNITY_CACHE = Path(os.getenv("COMMUNITY_CACHE", "data/.community_cache.json"))
OUTPUT_INDEX = RULES_DIR / "_index.json"


def load_findings(path: str) -> list[dict]:
    """Load findings from JSON file."""
    p = Path(path)
    if not p.exists():
        print(f"[!] File not found: {path}")
        return []
    with open(p) as f:
        data = json.load(f)
    if isinstance(data, dict):
        return data.get("findings", [data])
    return data


def load_cves(path: str) -> list[dict]:
    """Load CVE records from JSON file."""
    p = Path(path)
    if not p.exists():
        return []
    with open(p) as f:
        return json.load(f)


def generate_from_cve_record(cve: dict, target_lang: str = "python") -> Optional[dict]:
    """Generate a Semgrep rule dict from a CVE record."""
    cve_id = cve.get("cve_id", "")
    desc = cve.get("description", "")
    cwe = cve.get("cwe_id", cve.get("cwe", ""))
    if not cve_id or not desc:
        return None
    return generate_from_cve(cve_id, desc, target_lang, cwe)


def write_rules(rules: list[dict], dry_run: bool = False) -> tuple[int, int]:
    """Write rules to RULES_DIR. Returns (written, skipped)."""
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    written, skipped = 0, 0

    for rule in rules:
        rule_id = rule.get("rule_id", "")
        yaml = rule.get("yaml_content", "")
        if not rule_id or not yaml:
            skipped += 1
            continue

        # Validate
        valid, err = validate_rule(yaml, rule_id)
        if not valid:
            print(f"  [!] Skipping {rule_id}: {err}")
            skipped += 1
            continue

        # Write
        path = RULES_DIR / f"{rule_id}.yaml"
        if dry_run:
            print(f"  [~] Would write: {path}")
        else:
            path.write_text(yaml)
            print(f"  [+] {path}")
            written += 1

    return written, skipped


def update_index(rules: list[dict]):
    """Update the rules index file."""
    index = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "total_rules": len(rules),
        "by_cwe": {},
        "by_language": {},
        "rules": [],
    }
    for rule in rules:
        cwe = rule.get("cwe_id", "unknown")
        lang = rule.get("language", "unknown")
        index["by_cwe"].setdefault(cwe, 0)
        index["by_cwe"][cwe] += 1
        index["by_language"].setdefault(lang, 0)
        index["by_language"][lang] += 1
        index["rules"].append({
            "rule_id": rule["rule_id"],
            "cwe_id": cwe,
            "language": lang,
            "severity": rule.get("severity", "WARNING"),
            "message": rule.get("message", ""),
            "source": rule.get("metadata", {}).get("source", "unknown"),
        })

    with open(OUTPUT_INDEX, "w") as f:
        json.dump(index, f, indent=2)
    print(f"\n[*] Index updated: {OUTPUT_INDEX}")
    print(f"[*] Total rules: {len(rules)}")
    for cwe, cnt in sorted(index["by_cwe"].items()):
        print(f"    {cwe}: {cnt}")


def get_community_findings() -> list[dict]:
    """Fetch recent community findings from MySQL or local cache."""
    if COMMUNITY_CACHE.exists():
        cache_age = time.time() - COMMUNITY_CACHE.stat().st_mtime
        if cache_age < 3600:  # 1hr cache
            with open(COMMUNITY_CACHE) as f:
                return json.load(f)

    # Try MySQL
    try:
        import mysql.connector
        db = mysql.connector.connect(
            host=os.environ["MYSQL_HOST"],
            user=os.environ["MYSQL_USER"],
            password=os.environ["MYSQL_PASSWORD"],
            database=os.environ["MYSQL_DATABASE"],
        )
        cur = db.cursor(dictionary=True)
        cur.execute("""
            SELECT id, title, severity, cwe_id, snippet, language,
                   scanner_source, confidence, cvss_score
            FROM community_findings
            WHERE status = 'verified'
            ORDER BY created_at DESC
            LIMIT 100
        """)
        findings = cur.fetchall()
        cur.close(); db.close()
        # Cache
        COMMUNITY_CACHE.parent.mkdir(parents=True, exist_ok=True)
        with open(COMMUNITY_CACHE, "w") as f:
            json.dump(findings, f)
        return findings
    except Exception as e:
        print(f"[!] MySQL unavailable (using empty cache): {e}")
        return []


def run_pipeline(finding: dict) -> Optional[dict]:
    """Convert a community finding dict to a SemgrepRule."""
    from scanners.semgrep_rule_gen import SemgrepRule
    from scanners.canonical import Finding

    f = Finding(
        title=finding.get("title", ""),
        severity=finding.get("severity", "MEDIUM"),
        scanner_source=finding.get("scanner_source", "community"),
        cwe_id=finding.get("cwe_id"),
        language=finding.get("language"),
        snippet=finding.get("snippet"),
        confidence=finding.get("confidence", "MEDIUM"),
        cvss_score=finding.get("cvss_score"),
        id=finding.get("id", ""),
    )
    return generate_from_finding(f, target_lang=finding.get("language", "python"))


RULES_DIR = Path(os.getenv("RULES_DIR", "data/semgrep_rules"))

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Auto-generate Semgrep rules from CodeHunter findings and CVEs")
    parser.add_argument("--findings", help="JSON file with community findings")
    parser.add_argument("--cve-list", help="JSON file with CVE records")
    parser.add_argument("--output-dir", help=f"Output directory (default: {RULES_DIR})")
    parser.add_argument("--dry-run", action="store_true", help="Don't write files, just show what would be generated")
    parser.add_argument("--watch", action="store_true", help="Run continuously every 30 min")
    parser.add_argument("--min-confidence", default="MEDIUM", help="Minimum confidence threshold (HIGH/MEDIUM/LOW)")
    args = parser.parse_args()



    CONF_LEVELS = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    min_conf = CONF_LEVELS.get(args.min_confidence, 1)

    def process_once():
        rules = []
        count = 0

        # From community findings
        source = "community" if not args.findings else f"file:{args.findings}"
        findings = get_community_findings() if not args.findings else load_findings(args.findings)

        for f in findings:
            conf = f.get("confidence", "MEDIUM")
            if CONF_LEVELS.get(conf, 1) > min_conf:
                continue
            rule = run_pipeline(f)
            if rule:
                rules.append(rule.__dict__)
                count += 1

        # From CVE list
        if args.cve_list:
            for cve in load_cves(args.cve_list):
                for lang in ["python", "javascript", "go", "java"]:
                    rule = generate_from_cve_record(cve, lang)
                    if rule:
                        rules.append(rule.__dict__)
                        count += 1

        print(f"\n[*] Generated {count} rules from {source}")
        written, skipped = write_rules(rules, dry_run=args.dry_run)
        if not args.dry_run:
            update_index(rules)
        print(f"[*] Wrote: {written} | Skipped: {skipped}")
        return written

    if args.watch:
        print(f"[*] Running in watch mode (30 min intervals)")
        while True:
            process_once()
            print(f"[*] Next run in 30 min...")
            time.sleep(1800)
    else:
        process_once()


if __name__ == "__main__":
    main()