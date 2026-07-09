#!/usr/bin/env python3
"""
Broker Contribution Manager — RedFlag
=====================================
Enables RedFlag users to opt-in to anonymously share newly discovered breach
data with a community broker registry. Contributed data strengthens GhostOut's
broker removal pipeline and expands RedFlag's threat intelligence for all users.

MITHRIL Ethos applied:
  - Individual sovereignty first:  sharing is fully opt-in, no data leaves
    the user's machine without explicit consent
  - AI as amplifier:            patterns in contributed data improve broker discovery
    for all users without exposing individual identities
  - Defense in depth:           contributed data is stripped of PII before submission,
    anonymized by aggregation, and only non-identifying fields are transmitted
  - Open by default:            the contribution schema is public, the shared registry
    is open, and the submission endpoint is documented
  - Self-hostable:             users can run their own broker registry node or
    point submissions at the MITHRIL public registry

What is shared (anonymous — NO PII):
  - Breach name / source name (e.g. "LinkedIn 2021")
  - Breach date (year only, no day/month)
  - Data classes exposed in the breach (e.g. "email", "password", "phone")
  - The broker/organization responsible (e.g. "LinkedIn")

What is NEVER shared:
  - Email addresses, names, usernames, passwords, IP addresses
  - Specific breach entry details

Usage:
  - Automatically called by breach_aggregator after a breach scan
    when REDFLAG_CONTRIBUTE=true is set
  - Can be run standalone: python broker_contribution.py --submit-all
  - Review pending: python broker_contribution.py --review
"""
import os, json, sqlite3
from datetime import datetime, timezone
from typing import Optional
from dataclasses import dataclass

# ── Configuration ───────────────────────────────────────────────────────────────
ENABLED = os.environ.get("REDFLAG_CONTRIBUTE", "").lower() in ("1", "true", "yes")
CONTRIBUTION_URL = os.environ.get(
    "REDFLAG_CONTRIBUTION_URL",
    "https://broker.mithril.security/api/contribute",
)
LOCAL_DB_PATH = os.environ.get("REDFLAG_CONTRIBUTION_DB", "/tmp/redflag_contributions.db")


@dataclass
class ContributionRecord:
    """An anonymous breach contribution ready for submission."""
    # Required fields first (no defaults)
    breach_name: str          # "LinkedIn 2021" — no PII
    source: str              # "hibp" | "dehashed" | "leakcheck"
    breach_date_year: int     # year only (e.g. 2021)
    data_classes: list[str]   # ["email", "password", "phone"] — no values
    broker_name: str          # organization responsible
    # Optional fields (defaults) — must come after required fields
    id: Optional[int] = None  # set by DB
    discovered_at: str = ""     # ISO timestamp
    submitted: bool = False

# ── Local DB ────────────────────────────────────────────────────────────────
def _ensure_db() -> None:
    conn = sqlite3.connect(LOCAL_DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS pending_contributions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            breach_name TEXT NOT NULL,
            source TEXT NOT NULL,
            breach_date_year INTEGER,
            data_classes TEXT NOT NULL,
            broker_name TEXT NOT NULL,
            discovered_at TEXT NOT NULL,
            submitted INTEGER DEFAULT 0,
            submitted_at TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS submission_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            submitted_at TEXT NOT NULL,
            breach_name TEXT NOT NULL,
            source TEXT NOT NULL,
            http_status INTEGER,
            response_body TEXT,
            success INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


def _open_db():
    conn = sqlite3.connect(LOCAL_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ── PII Stripping ────────────────────────────────────────────────────────────
_PII_LABELS = {
    "password", "pass", "pwd", "secret", "token", "api_key", "apikey",
    "ssn", "credit_card", "creditcard", "phone", "phone_number",
}


def _looks_like_pii(value: str) -> bool:
    """
    Heuristic: flag values that look like they contain PII.
    Returns False for bare data-class labels (those are safe to share).
    """
    if not value:
        return True
    # Email pattern
    if "@" in value and "." in value and len(value) < 120:
        return True
    # Password/secret/token-like strings — but NOT the bare data-class label
    if any(k in value.lower() for k in ("pass", "pwd", "secret", "token")):
        if value.lower().strip() in _PII_LABELS:
            return False
        return True
    # URL with params
    if value.startswith("http") and any(x in value for x in ("=", "/", "?")):
        return True
    # Long hash-like strings
    if len(value) > 40 and not value[0].isalpha():
        return True
    return False


def _infer_broker_name(breach_name: str) -> str:
    """Derive the broker/organization name from a breach name."""
    name = breach_name
    for yr in ("2021", "2022", "2023", "2024", "2025"):
        name = name.replace(yr, "").strip()
    broker_map = {
        "linkedin": "LinkedIn",
        "facebook": "Meta / Facebook",
        "dropbox": "Dropbox",
        "adobe": "Adobe",
        "canva": "Canva",
        "myfitnesspal": "MyFitnessPal",
        "strava": "Strava",
    }
    lower = name.lower()
    for key, val in broker_map.items():
        if key in lower:
            return val
    return name.title().strip()


# ── Core API ────────────────────────────────────────────────────────────────
def _anonymize_breach(
    breach_entry: dict,
    source: str,
    known_broker: Optional[str] = None,
) -> Optional[ContributionRecord]:
    """
    Strip ALL PII from a breach entry and produce an anonymous ContributionRecord.
    Only non-identifying, useful broker-discovery fields are retained.
    """
    if not ENABLED:
        return None

    breach_name = (
        breach_entry.get("name")
        or breach_entry.get("title")
        or breach_entry.get("Source", "")
    )
    if not breach_name or len(breach_name) < 2:
        return None

    # Strip PII from data classes (keep bare labels like "password", "phone")
    raw_classes = breach_entry.get("data_classes", [])
    data_classes = sorted(set(
        str(cls).lower().strip()
        for cls in raw_classes
        if cls and not _looks_like_pii(str(cls))
    ))
    if not data_classes:
        data_classes = [_infer_data_class(source)]

    # Extract year only (no month/day)
    year = None
    date_val = (
        breach_entry.get("breach_date")
        or breach_entry.get("date")
        or breach_entry.get("added_date", "")
    )
    if date_val:
        try:
            year = int(str(date_val)[:4])
            if year < 1970 or year > 2030:
                year = None
        except (ValueError, TypeError):
            pass

    broker_name = known_broker or _infer_broker_name(breach_name)

    return ContributionRecord(
        breach_name=breach_name,
        source=source,
        breach_date_year=year,
        data_classes=data_classes,
        broker_name=broker_name,
        submitted=False,
    )


def _infer_data_class(source: str) -> str:
    fallbacks = {
        "hibp": "email",
        "dehashed": "email",
        "leakcheck": "email",
        "breachforums": "email",
    }
    return fallbacks.get(source.lower(), "unknown")


def queue_contribution(record: ContributionRecord) -> int:
    """Add an anonymous breach record to the local pending queue. Returns row ID."""
    _ensure_db()
    conn = _open_db()
    cur = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    cur.execute("""
        INSERT INTO pending_contributions
        (breach_name, source, breach_date_year, data_classes, broker_name, discovered_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        record.breach_name,
        record.source,
        record.breach_date_year,
        json.dumps(record.data_classes),
        record.broker_name,
        now,
    ))
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def get_pending() -> list[ContributionRecord]:
    """Get all unsubmitted contributions in the queue."""
    _ensure_db()
    conn = _open_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM pending_contributions WHERE submitted=0 ORDER BY discovered_at DESC"
    )
    rows = cur.fetchall()
    conn.close()
    results = []
    for r in rows:
        results.append(ContributionRecord(
            id=r["id"],
            breach_name=r["breach_name"],
            source=r["source"],
            breach_date_year=r["breach_date_year"],
            data_classes=json.loads(r["data_classes"]),
            broker_name=r["broker_name"],
            discovered_at=r["discovered_at"],
            submitted=bool(r["submitted"]),
        ))
    return results


def mark_submitted(ids: list[int]) -> int:
    """Mark contribution IDs as submitted. Returns count updated."""
    if not ids:
        return 0
    _ensure_db()
    conn = _open_db()
    cur = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    placeholders = ",".join("?" * len(ids))
    cur.execute(
        f"UPDATE pending_contributions SET submitted=1, submitted_at=? "
        f"WHERE id IN ({placeholders})",
        [now] + ids,
    )
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return affected


def submit_pending(url: str = CONTRIBUTION_URL, batch_size: int = 50) -> dict:
    """Submit all pending anonymous contributions to the community broker registry."""
    if not ENABLED:
        return {
            "status": "disabled",
            "message": "REDFLAG_CONTRIBUTE is not set. Enable with: export REDFLAG_CONTRIBUTE=1",
        }

    pending = get_pending()
    if not pending:
        return {"status": "ok", "submitted": 0, "message": "No pending contributions"}

    batches = [pending[i:i+batch_size] for i in range(0, len(pending), batch_size)]
    submitted_ids = []
    errors = []

    for batch in batches:
        payload = {
            "contributions": [
                {
                    "breach_name": r.breach_name,
                    "source": r.source,
                    "breach_year": r.breach_date_year,
                    "data_classes": r.data_classes,
                    "broker_name": r.broker_name,
                }
                for r in batch
            ],
            "submitted_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            import requests
            resp = requests.post(
                url,
                json=payload,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "MITHRIL-RedFlag/1.0",
                    "X-RedFlag-Contrib": "1",
                },
                timeout=15,
            )
            if resp.status_code in (200, 201, 202):
                submitted_ids.extend(r.id for r in batch)
                _log_submission(batch, resp.status_code, resp.text[:200], True)
            else:
                errors.append(f"HTTP {resp.status_code}: {resp.text[:100]}")
                _log_submission(batch, resp.status_code, resp.text[:200], False)
        except requests.RequestException as e:
            errors.append(str(e))
            _log_submission(batch, None, str(e), False)

    mark_submitted(submitted_ids)

    return {
        "status": "ok",
        "submitted": len(submitted_ids),
        "errors": errors,
        "message": f"Submitted {len(submitted_ids)} anonymous breach record(s) to community registry",
    }


def _log_submission(
    batch: list[ContributionRecord],
    status: Optional[int],
    body: str,
    success: bool,
) -> None:
    _ensure_db()
    conn = _open_db()
    cur = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    for r in batch:
        cur.execute("""
            INSERT INTO submission_log (submitted_at, breach_name, source, http_status, response_body, success)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (now, r.breach_name, r.source, status, body[:500], 1 if success else 0))
    conn.commit()
    conn.close()


# ── Integration ────────────────────────────────────────────────────────────
def contribute_breach_data(breach_results: dict) -> dict:
    """
    Called after full_breach_scan. Extracts anonymous breach records and queues
    them for community contribution. NO PII is ever transmitted.
    """
    if not ENABLED:
        return {"status": "skipped", "reason": "contribution disabled"}

    # Wire up the individual source results into the contribution pipeline
    # full_breach_scan stores each source's raw result; we anonymize them here
    source_map = [
        ("hibp",     breach_results.get("_hibp_result")),
        ("dehashed",  breach_results.get("_dehashed_result")),
        ("leakcheck",  breach_results.get("_leakcheck_result")),
    ]

    queued = 0
    for source, result in source_map:
        if not result or (isinstance(result, dict) and "error" in result):
            continue
        breaches = result.get("breaches", []) if isinstance(result, dict) else []
        for b in breaches:
            record = _anonymize_breach(b, source=source)
            if record:
                queue_contribution(record)
                queued += 1

    if queued == 0:
        return {"status": "no_contributions", "queued": 0}

    return {
        "status": "queued",
        "queued": queued,
        "message": f"Queued {queued} anonymous breach record(s). "
                   f"Run --submit-all to transmit.",
    }


# ── CLI ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(
        description="RedFlag Broker Contribution Manager — MITHRIL community",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--review", action="store_true", help="Show pending contributions")
    group.add_argument("--submit-all", action="store_true", help="Submit pending to community registry")
    group.add_argument("--status", action="store_true", help="Show contribution status")
    group.add_argument("--enable", action="store_true", help="Show enable instructions")
    group.add_argument("--disable", action="store_true", help="Show disable instructions")
    args = parser.parse_args()

    if args.enable:
        print("Contribution enabled. Set in environment: export REDFLAG_CONTRIBUTE=1")
        print("Or add to ~/.bashrc: export REDFLAG_CONTRIBUTE=1")
    elif args.disable:
        print("Contribution disabled. Unset: unset REDFLAG_CONTRIBUTE")
    elif args.status:
        _ensure_db()
        conn = _open_db()
        cur = conn.cursor()
        cur.execute(
            "SELECT COUNT(*) as total, SUM(submitted) as done FROM pending_contributions"
        )
        row = cur.fetchone()
        conn.close()
        print(f"Contribution: {'ENABLED' if ENABLED else 'DISABLED'}")
        print(f"Total records: {row['total']}")
        print(f"Submitted: {row['done'] or 0}")
        print(f"Pending: {row['total'] - (row['done'] or 0)}")
    elif args.review:
        pending = get_pending()
        if not pending:
            print("No pending contributions.")
        else:
            print(f"Pending contributions ({len(pending)}):\n")
            for r in pending:
                print(f"  [{r.source}] {r.breach_name} ({r.broker_name})")
                print(f"    Data: {', '.join(r.data_classes)}")
                print(f"    Year: {r.breach_date_year or 'unknown'}")
                print(f"    Discovered: {r.discovered_at}")
                print()
    elif args.submit_all:
        print(f"Submitting to: {CONTRIBUTION_URL}")
        print("(Anonymized data only — no email addresses or passwords transmitted)\n")
        result = submit_pending()
        print(f"Result: {result['message']}")
        if result.get("errors"):
            print(f"Errors ({len(result['errors'])}):")
            for e in result["errors"]:
                print(f"  - {e}")
