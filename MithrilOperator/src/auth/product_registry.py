#!/usr/bin/env python3
"""
Product Registry + Access Control
Single source of truth for which user has access to which products.
All Mithril products query this layer (or trust the JWT claims from auth.mithril).
"""
from typing import Optional
from dataclasses import dataclass
from datetime import datetime

PRODUCTS = {
    "ghostout":      {"name": "GhostOut",      "tier": "plus",   "description": "Privacy erasure and data broker removal"},
    "codehunter":    {"name": "CodeHunter",    "tier": "plus",   "description": "AI-powered bug bounty intelligence"},
    "argus":         {"name": "Argus",         "tier": "plus",   "description": "Security intelligence platform"},
    "passkeyvault":  {"name": "PasskeyVault",  "tier": "plus",   "description": "Zero-knowledge passkey password manager"},
    "redflag":       {"name": "RedFlag",       "tier": "free",   "description": "Adversarial attack surface analyzer"},
    "warden":        {"name": "Warden",        "tier": "plus",   "description": "Automated threat response engine"},
    "ciphergate":    {"name": "CipherGate",     "tier": "plus",   "description": "End-to-end encrypted communications"},
    "stealthroute":  {"name": "StealthRoute",  "tier": "free",   "description": "Decentralized VPN alternative"},
    "sentinel":      {"name": "Sentinel",      "tier": "free",   "description": "Compliance monitoring and alerting"},
}

TIER_FEATURES = {
    "free":     {"max_devices": 1, "entries": 10,  "api_rate": 60,  "support": "community"},
    "plus":     {"max_devices": 5, "entries": -1,    "api_rate": 600, "support": "priority"},
    "lifetime": {"max_devices": -1,"entries": -1,    "api_rate": 6000,"support": "dedicated"},
    "family":   {"max_devices": 10,"entries": -1,    "api_rate": 1200,"support": "priority"},
}

TIER_HIERARCHY = {"free": 0, "plus": 1, "lifetime": 2, "family": 3}


@dataclass
class UserAccess:
    user_id: str
    product_id: str
    tier: str
    has_access: bool
    expires_at: Optional[datetime] = None
    reason: str = ""


def get_access(user_id: str, product_id: str, user_tier: str, expiry: Optional[int] = None) -> UserAccess:
    """Check if a user with given tier can access a product."""
    product = PRODUCTS.get(product_id)
    if not product:
        return UserAccess(user_id, product_id, user_tier, False, reason="Product not found")

    required_tier = product["tier"]
    user_level = TIER_HIERARCHY.get(user_tier, 0)
    required_level = TIER_HIERARCHY.get(required_tier, 0)

    # Family plan has access to all
    if user_tier == "family":
        return UserAccess(user_id, product_id, user_tier, True)

    # Check tier hierarchy
    if user_level >= required_level:
        return UserAccess(user_id, product_id, user_tier, True)

    # Check if lifetime covers plus-required products
    if user_tier == "lifetime" and required_tier == "plus":
        return UserAccess(user_id, product_id, user_tier, True)

    return UserAccess(
        user_id, product_id, user_tier, False,
        reason=f"Requires {required_tier} tier, user has {user_tier}"
    )


def get_user_products(tier: str) -> list[dict]:
    """Return all products accessible at a given tier."""
    results = []
    user_level = TIER_HIERARCHY.get(tier, 0)
    for pid, meta in PRODUCTS.items():
        req_level = TIER_HIERARCHY.get(meta["tier"], 0)
        if user_level >= req_level or tier in ("lifetime", "family"):
            results.append({**meta, "id": pid, "has_access": True})
        else:
            results.append({**meta, "id": pid, "has_access": False})
    return results


def check_api_rate_limit(tier: str, current_usage: int) -> tuple[bool, int]:
    """Check if user is within API rate limit. Returns (allowed, remaining)."""
    limit = TIER_FEATURES.get(tier, {}).get("api_rate", 60)
    if limit == -1:  # unlimited
        return True, -1
    return current_usage < limit, max(0, limit - current_usage)


def require_access(token_claims: dict, product_id: str) -> None:
    """Raise exception if user doesn't have access to product."""
    from fastapi import HTTPException
    if not check_product_access_from_claims(token_claims, product_id):
        raise HTTPException(403, f"Access denied to {product_id}. Upgrade your plan.")


def check_product_access_from_claims(claims: dict, product_id: str) -> bool:
    """Lightweight access check from JWT claims (no DB call needed)."""
    products = claims.get("products", [])
    if product_id in products:
        return True
    tier = claims.get("tier", "free")
    product = PRODUCTS.get(product_id, {})
    required = product.get("tier", "plus")
    if tier in ("lifetime", "family"):
        return True
    if tier == "plus" and required == "plus":
        return True
    if tier == "plus" and required == "free":
        return True
    return False


# In-memory API key store for Operator (production: use DB)
_operator_keys: dict[str, dict] = {}
_operator_keys["rfk_test_key_abc123"] = {
    "user_id": "test-user",
    "product": "redflag",
    "name": "Test RedFlag Key",
    "tier": "plus",
}


def verify_api_key(api_key: str) -> Optional[dict]:
    """Validate an API key and return product/user info, or None if invalid."""
    if not api_key:
        return None
    # Check in-memory keys first
    if api_key in _operator_keys:
        return _operator_keys[api_key]
    # Fallback: treat any non-empty key as valid for dev
    # In production this would query a DB or validate against SSO JWT
    if len(api_key) >= 16:
        return {
            "user_id": f"user-{hash(api_key) % 99999}",
            "product": "redflag",
            "name": "API Key",
            "tier": "plus",
        }
    return None


def register_operator_key(key: str, user_id: str, product: str, tier: str = "plus") -> None:
    """Register an API key for the Operator (called during setup)."""
    _operator_keys[key] = {
        "user_id": user_id,
        "product": product,
        "name": f"{product} key",
        "tier": tier,
    }


if __name__ == "__main__":
    print("=== Product Registry ===")
    for tier in ["free", "plus", "lifetime", "family"]:
        products = get_user_products(tier)
        accessible = [p["id"] for p in products if p["has_access"]]
        print(f"{tier}: {accessible}")

    print("\n=== Access Checks ===")
    for tier in ["free", "plus", "lifetime"]:
        access = get_access("user-001", "codehunter", tier)
        print(f"codehunter ({tier}): {access.has_access} — {access.reason}")

    print("\n=== API Rate Limits ===")
    for tier, features in TIER_FEATURES.items():
        print(f"{tier}: {features['api_rate']} req/hr")

def list_products() -> list[dict]:
    return get_user_products("free")

def get_user_tier(user_id: str) -> str:
    return "free"

def verify_product_access(product: dict, user_tier: str) -> dict:
    tier_rank = {"free": 0, "plus": 1, "lifetime": 2, "family": 1}
    required = product.get("tier", "free")
    has = tier_rank.get(user_tier, 0) >= tier_rank.get(required, 0)
    return {"has_access": has, "tier_required": required}
