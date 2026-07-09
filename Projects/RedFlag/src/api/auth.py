#!/usr/bin/env python3
"""
RedFlag API Key Auth Layer
Provides API key generation, validation, and management.
Supports per-user keys stored in the same SQLite DB.
"""
import os, sqlite3, secrets, hashlib, hmac
from datetime import datetime, timezone
from typing import Optional
from dataclasses import dataclass
from enum import Enum
from fastapi import HTTPException, Header, Request
from pydantic import BaseModel

from logging_config import get_logger
log = get_logger("api.auth")


DB_PATH = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


class KeyScope(str, Enum):
    READ = "read"       # Dashboard, status, alerts
    WRITE = "write"     # Add/remove entries, trigger scans
    ADMIN = "admin"     # Key management, reference DB rebuild
    WEBHOOK = "webhook" # Agent callbacks, code submission


@dataclass
class APIKey:
    id: int
    key_id: str          # Public identifier (e.g., rfk_abc123...)
    key_prefix: str      # First 8 chars shown in UI for identification
    user_email: str
    name: str            # User-assigned label (e.g., "RedFlag Dashboard Key")
    scopes: list[KeyScope]
    created_at: str
    last_used: Optional[str]
    active: bool
    rate_limit: int      # requests per minute


def _init_auth_db():
    """Create the api_keys table if it doesn't exist."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_id TEXT UNIQUE NOT NULL,
            key_hash TEXT NOT NULL,
            key_prefix TEXT NOT NULL,
            user_email TEXT NOT NULL,
            name TEXT NOT NULL,
            scopes TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            last_used TEXT,
            active INTEGER DEFAULT 1,
            rate_limit INTEGER DEFAULT 60,
            UNIQUE(user_email, name)
        )
    """)
    conn.commit()
    conn.close()


def _gen_key_id() -> tuple[str, str]:
    """Generate a new API key. Returns (full_key, key_id)."""
    full_key = f"rfk_{secrets.token_urlsafe(24)}"
    key_id = hashlib.sha256(full_key.encode()).hexdigest()[:16]
    return full_key, key_id


def _hash_key(key: str) -> str:
    """Store the key as a SHA-256 hash (we never store plaintext keys)."""
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(
    user_email: str,
    name: str,
    scopes: list[KeyScope],
    rate_limit: int = 60,
) -> dict:
    """
    Create a new API key for a user.
    Returns the FULL plaintext key (shown only once).
    """
    _init_auth_db()
    full_key, key_id = _gen_key_id()
    key_prefix = full_key[4:12]  # rfk_xxxxxxx — shown in UI
    key_hash = _hash_key(full_key)
    scopes_str = ",".join(s.value for s in scopes)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO api_keys (key_id, key_hash, key_prefix, user_email, name, scopes, rate_limit)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (key_id, key_hash, key_prefix, user_email, name, scopes_str, rate_limit))
        conn.commit()
        key_record_id = cur.lastrowid
        conn.close()
        return {
            "status": "created",
            "key_id": key_id,
            "key_prefix": key_prefix,
            "full_key": full_key,
            "name": name,
            "scopes": [s.value for s in scopes],
            "rate_limit": rate_limit,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "warning": "Store this key securely — it will not be shown again.",
        }
    except Exception as e:
        conn.close()
        # Duplicate name for this user
        return {"status": "error", "message": str(e)}


def validate_key(full_key: str) -> Optional[APIKey]:
    """
    Validate an API key and return the key record.
    Returns None if invalid, expired, or revoked.
    """
    _init_auth_db()
    key_hash = _hash_key(full_key)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM api_keys WHERE key_hash=? AND active=1", (key_hash,))
    row = cur.fetchone()
    conn.close()

    if not row:
        return None

    # Update last_used
    conn2 = sqlite3.connect(DB_PATH)
    cur2 = conn2.cursor()
    cur2.execute("UPDATE api_keys SET last_used=? WHERE id=?", (datetime.now(timezone.utc).isoformat(), row["id"]))
    conn2.commit()
    conn2.close()

    return APIKey(
        id=row["id"],
        key_id=row["key_id"],
        key_prefix=row["key_prefix"],
        user_email=row["user_email"],
        name=row["name"],
        scopes=[KeyScope(s) for s in row["scopes"].split(",")],
        created_at=row["created_at"],
        last_used=row["last_used"],
        active=bool(row["active"]),
        rate_limit=row["rate_limit"],
    )


def list_keys(user_email: str) -> list[APIKey]:
    """List all API keys for a user (does not include full key)."""
    _init_auth_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM api_keys WHERE user_email=? ORDER BY created_at DESC", (user_email,))
    rows = cur.fetchall()
    conn.close()
    return [
        APIKey(
            id=r["id"],
            key_id=r["key_id"],
            key_prefix=r["key_prefix"],
            user_email=r["user_email"],
            name=r["name"],
            scopes=[KeyScope(s) for s in r["scopes"].split(",")],
            created_at=r["created_at"],
            last_used=r["last_used"],
            active=bool(r["active"]),
            rate_limit=r["rate_limit"],
        )
        for r in rows
    ]


def revoke_key(key_id: str, user_email: str) -> dict:
    """Revoke an API key."""
    _init_auth_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("UPDATE api_keys SET active=0 WHERE key_id=? AND user_email=?", (key_id, user_email))
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return {"status": "revoked" if affected else "not_found", "key_id": key_id}


def check_scope(key: APIKey, required: KeyScope) -> bool:
    """Check if an API key has a required scope."""
    return required in key.scopes


# ── FastAPI Dependency ──────────────────────────────────────────────────────

def get_api_key(request: Request, x_api_key: Optional[str] = Header(None)) -> APIKey:
    """
    FastAPI dependency that validates the X-API-Key header.
    Returns the APIKey record if valid, raises HTTPException otherwise.
    """
    if not x_api_key:
        raise HTTPException(401, {
            "error": "missing_api_key",
            "message": "X-API-Key header is required",
            "hint": "Create an API key at GET /keys or POST /keys",
        })

    key = validate_key(x_api_key)
    if not key:
        raise HTTPException(401, {
            "error": "invalid_api_key",
            "message": "Invalid or revoked API key",
        })

    # Apply per-key rate limiting via header
    request.state.api_key = key
    return key


def require_scope(required: KeyScope):
    """
    FastAPI dependency factory — requires a specific scope.
    Use as: Depends(require_scope(KeyScope.WRITE))
    """
    def _check_scope(x_api_key: Optional[str] = Header(None)):
        if not x_api_key:
            raise HTTPException(401, "Missing API key")
        key = validate_key(x_api_key)
        if not key:
            raise HTTPException(401, "Invalid API key")
        if required not in key.scopes:
            raise HTTPException(403, {
                "error": "insufficient_scope",
                "message": f"This endpoint requires the '{required.value}' scope",
                "your_scopes": [s.value for s in key.scopes],
            })
        return key
    return _check_scope


if __name__ == "__main__":
    _init_auth_db()
    # Demo: create a test key
    result = create_key(
        user_email="test@example.com",
        name="Test Key",
        scopes=[KeyScope.READ, KeyScope.WRITE],
    )
    print("Created key:", result)
    full = result["full_key"]
    validated = validate_key(full)
    print("Validated:", validated)
    print("Has READ:", check_scope(validated, KeyScope.READ))
    print("Has ADMIN:", check_scope(validated, KeyScope.ADMIN))