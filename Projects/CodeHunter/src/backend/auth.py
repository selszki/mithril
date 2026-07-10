"""
Auth + Rate Limiting for CodeHunter
- Bearer token auth (API key lookup in MySQL)
- Sliding-window rate limit per user tier (free: 100/hr, paid: 1000/hr)
- Optional auth for contribution endpoints
- API keys hashed with bcrypt at rest — resists brute-force if DB is leaked
"""
import os, time, hashlib, re, secrets
from typing import Optional, Literal
from functools import wraps

import bcrypt    # bcrypt for API key hashing at rest
import mysql.connector
from fastapi import Request, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dataclasses import dataclass

# ── Tier limits ────────────────────────────────────────────────────────────────
TIER_LIMITS: dict[Literal["free", "paid"], int] = {
    "free": 100,   # requests per hour
    "paid": 1000,
}
WINDOW_SECS = 3600  # 1-hour sliding window

security = HTTPBearer(auto_error=False)

# ── DB Pool ─────────────────────────────────────────────────────────────────────
_pool: Optional[mysql.connector.pooling.MySQLConnectionPool] = None

def _get_pool() -> mysql.connector.pooling.MySQLConnectionPool:
    global _pool
    if _pool is None:
        _pool = mysql.connector.pooling.MySQLConnectionPool(
            pool_name="codehunter-pool",
            pool_size=5,
            pool_reset_session=True,
            host=os.environ["MYSQL_HOST"],
            port=int(os.environ.get("MYSQL_PORT", 3306)),
            user=os.environ["MYSQL_USER"],
            password=os.environ["MYSQL_PASSWORD"],
            database=os.environ["MYSQL_DATABASE"],
            charset="utf8mb4",
            autocommit=True,
            pool_recycle=900,   # 15 min — avoids MySQL 8h session timeout issues
        )
    return _pool

def get_db():
    """Get a MySQL connection from the pool (caller must .close() it)."""
    return _get_pool().get_connection()

def get_db_conn():
    """Context manager for MySQL connections (handles .close() automatically)."""
    conn = get_db()
    try:
        yield conn
    finally:
        conn.close()

# ── Auth ──────────────────────────────────────────────────────────────────────
async def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    """Validate Bearer token, return user dict or raise 401.

    Strategy: load all active (user_id, api_key_hash) pairs from MySQL and
    bcrypt-compare the presented token against each stored hash. This keeps
    all hashes in memory and never does a direct token comparison in SQL,
    so a DB leak doesn't expose usable API keys.
    """
    if not creds:
        raise HTTPException(401, "Missing Authorization header")
    token = creds.credentials.strip()
    if not token:
        raise HTTPException(401, "Empty token")

    try:
        db = get_db()
        cur = db.cursor(dictionary=True)
        # Load all active key hashes — hashes stay in process memory
        cur.execute(
            "SELECT id, username, email, tier, created_at, api_key "
            "FROM users WHERE is_active=1 AND api_key IS NOT NULL"
        )
        rows = cur.fetchall()
        cur.close()
        db.close()

        for row in rows:
            try:
                if bcrypt.checkpw(token.encode(), row["api_key"].encode()):
                    return dict(row)
            except Exception:
                continue

        raise HTTPException(401, "Invalid or revoked API key")

    except mysql.connector.Error:
        raise HTTPException(503, "Database unavailable")


async def optional_user(
    creds: HTTPAuthorizationCredentials = Depends(security),
) -> Optional[dict]:
    """Return user dict if valid token present, else None."""
    if not creds or not creds.credentials:
        return None
    try:
        return await get_current_user(creds)
    except HTTPException:
        return None


# ── Rate Limiting ──────────────────────────────────────────────────────────────
async def check_rate_limit(user: dict) -> None:
    """Sliding-window rate limit. Raises 429 if over limit."""
    import redis as redis_lib
    uid = user["id"]
    tier = user.get("tier", "free")
    limit = TIER_LIMITS.get(tier, TIER_LIMITS["free"])

    try:
        r = redis_lib.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
        key = f"rl:{uid}"
        now = time.time()
        window_start = now - WINDOW_SECS

        pipe = r.pipeline()
        # Remove old entries outside the window
        pipe.zremrangebyscore(key, 0, window_start)
        # Count requests in current window
        pipe.zcard(key)
        # Add current request with timestamp as score
        pipe.zadd(key, {str(now): now})
        # Set TTL on the key
        pipe.expire(key, WINDOW_SECS + 1)
        results = pipe.execute()

        count = results[1]  # zcard result
        if count >= limit:
            # Remove the request we just added (since we're rejecting)
            r.zrem(key, str(now))
            reset = now + WINDOW_SECS
            raise HTTPException(
                429,
                f"Rate limit reached ({limit}/hr). Resets at {reset:.0f}. "
                f"Upgrade at https://codehunter.mithril.security"
            )
    except HTTPException:
        raise
    except Exception as e:
        # Redis down — be permissive rather than block legitimate users
        print(f"[RateLimit] Redis unavailable: {e}")


# ── API Key Generation ─────────────────────────────────────────────────────────
def generate_api_key() -> str:
    """Generate a secure random API key (32 bytes, hex = 64 chars)."""
    return secrets.token_hex(32)


def hash_api_key(key: str) -> str:
    """Store hashed keys in DB for revokable API keys."""
    return bcrypt.hashpw(key.encode(), bcrypt.gensalt()).decode()


def get_redis():
    """Return Redis client. Tests may patch this with a MagicMock."""
    import redis as _redis
    return _redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)


def create_api_token(user_id_or_email: str, label: str = "token") -> Optional[str]:
    """Create a new API key for the user, persist a bcrypt hash, and cache in Redis.

    Returns the plaintext API key exactly once (the caller must surface it
    to the end user immediately). Returns None if the DB is unavailable.
    """
    key = generate_api_key()
    hashed = hash_api_key(key)
    try:
        db = get_db()
        cur = db.cursor()
        cur.execute(
            "UPDATE users SET api_key=%s, updated_at=NOW() WHERE email=%s OR id=%s",
            (hashed, user_id_or_email, user_id_or_email),
        )
        db.commit()
        cur.close(); db.close()
    except Exception:
        return None
    try:
        r = get_redis()
        r.setex(f"apikey:{key[:12]}", 86400, hashed)
    except Exception:
        pass
    return key
