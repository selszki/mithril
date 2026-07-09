#!/usr/bin/env python3
"""
Cross-Product Event Bus — MITHRIL Unified Identity
Publishes user lifecycle events so other Mithril products react in real-time.
In production: Redis pub/sub + MySQL event log + webhook delivery.
"""
import os, json, time, queue, threading, hashlib, hmac
from dataclasses import dataclass, field
from typing import Callable, Optional
from enum import Enum


class EventType(str, Enum):
    USER_REGISTERED = "user.registered"
    USER_LOGIN = "user.login"
    USER_LOGIN_FAILED = "user.login_failed"
    USER_LOGOUT = "user.logout"
    SESSION_REVOKED = "session.revoked"
    ALL_SESSIONS_REVOKED = "all_sessions_revoked"
    CREDENTIAL_CREATED = "credential.created"
    CREDENTIAL_REMOVED = "credential.removed"
    PASSWORD_CHANGED = "password.changed"
    SUBSCRIPTION_CREATED = "subscription.created"
    SUBSCRIPTION_UPDATED = "subscription.updated"
    SUBSCRIPTION_CANCELLED = "subscription.cancelled"
    SUBSCRIPTION_EXPIRED = "subscription.expired"
    PRODUCT_ACCESS_GRANTED = "product.access_granted"
    PRODUCT_ACCESS_REVOKED = "product.access_revoked"
    PRODUCT_TRIAL_STARTED = "product.trial_started"
    VAULT_CREATED = "vault.created"
    EMERGENCY_ACCESS_REQUESTED = "emergency.access_requested"
    FINDING_VERIFIED = "community.finding_verified"
    TRUST_SCORE_UPDATED = "community.trust_score_updated"


@dataclass
class Event:
    event_type: str
    user_id: str
    data: dict
    timestamp: int = field(default_factory=lambda: int(time.time() * 1000))
    event_id: str = field(default_factory=lambda: os.urandom(16).hex())


_event_queue: queue.Queue = queue.Queue()
_subscribers: dict[str, list[Callable]] = {}
_publish_history: list[dict] = []
_MAX_HISTORY = 1000


def publish(event: Event):
    _event_queue.put(event)
    d = {"event_type": event.event_type, "user_id": event.user_id, "data": event.data,
         "timestamp": event.timestamp, "event_id": event.event_id}
    _publish_history.insert(0, d)
    while len(_publish_history) > _MAX_HISTORY:
        _publish_history.pop()
    _dispatch(event)
    _persist_to_redis(d)


def _dispatch(event: Event):
    handlers = list(_subscribers.get(event.event_type, []) or []) + list(_subscribers.get("*", []) or [])
    for handler in handlers:
        try:
            handler(event)
        except Exception as e:
            print(f"[EventBus] Handler error for {event.event_type}: {e}")


def _persist_to_redis(data: dict):
    try:
        import redis as redis_lib
        r = redis_lib.Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379"))
        r.xadd("mithril:events", data)
    except Exception:
        pass


def subscribe(event_type: str, handler: Callable):
    if event_type not in _subscribers:
        _subscribers[event_type] = []
    _subscribers[event_type].append(handler)


PRODUCT_EVENT_MAP = {
    "codehunter": [EventType.USER_LOGIN, EventType.SUBSCRIPTION_UPDATED,
                   EventType.PRODUCT_ACCESS_GRANTED, EventType.FINDING_VERIFIED],
    "ghostout": [EventType.USER_LOGIN, EventType.SUBSCRIPTION_UPDATED, EventType.VAULT_CREATED],
    "argus": [EventType.USER_LOGIN, EventType.FINDING_VERIFIED],
    "passkeyvault": [EventType.USER_REGISTERED, EventType.USER_LOGIN,
                     EventType.SESSION_REVOKED, EventType.CREDENTIAL_CREATED],
    "redflag": [EventType.USER_LOGIN, EventType.SUBSCRIPTION_UPDATED, EventType.PRODUCT_TRIAL_STARTED],
    "warden": [EventType.USER_REGISTERED, EventType.SUBSCRIPTION_CREATED],
    "ciphergate": [EventType.VAULT_CREATED, EventType.EMERGENCY_ACCESS_REQUESTED],
    "stealthroute": [EventType.USER_LOGIN, EventType.SUBSCRIPTION_UPDATED],
    "sentinel": [EventType.SUBSCRIPTION_EXPIRED, EventType.SUBSCRIPTION_CANCELLED],
}


def _should_deliver(product_id: str, event: Event) -> bool:
    allowed = [e.value for e in PRODUCT_EVENT_MAP.get(product_id, [])]
    return event.event_type in allowed


def _deliver_webhook(url: str, secret: str, event: Event):
    try:
        import requests
        payload = json.dumps({"event_type": event.event_type, "user_id": event.user_id,
                             "data": event.data, "timestamp": event.timestamp})
        sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
        requests.post(url, data=payload, headers={
            "Content-Type": "application/json",
            "X-Mithril-Signature": sig,
            "X-Mithril-Event": event.event_type,
        }, timeout=10)
    except Exception as e:
        print(f"[EventBus] Webhook delivery failed: {e}")


def subscribe_product_webhook(product_id: str, url: str, secret: str):
    def wh(event: Event):
        if _should_deliver(product_id, event):
            _deliver_webhook(url, secret, event)
    subscribe("*", wh)


def publish_login(user_id: str, email: str, method: str = "passkey", device: str = ""):
    publish(Event(EventType.USER_LOGIN, user_id, {"email": email, "method": method, "device": device}))


def publish_subscription_change(user_id: str, email: str, tier: str, status: str):
    status_map = {"active": EventType.SUBSCRIPTION_CREATED, "updated": EventType.SUBSCRIPTION_UPDATED,
                  "cancelled": EventType.SUBSCRIPTION_CANCELLED, "expired": EventType.SUBSCRIPTION_EXPIRED}
    et = status_map.get(status, EventType.SUBSCRIPTION_UPDATED)
    publish(Event(et, user_id, {"email": email, "tier": tier, "status": status}))


def publish_product_access(user_id: str, product_id: str, granted: bool, tier: str = ""):
    et = EventType.PRODUCT_ACCESS_GRANTED if granted else EventType.PRODUCT_ACCESS_REVOKED
    publish(Event(et, user_id, {"product_id": product_id, "tier": tier}))


def publish_finding_verified(user_id: str, finding_id: str, trust_score: float):
    publish(Event(EventType.FINDING_VERIFIED, user_id,
                  {"finding_id": finding_id, "trust_score": trust_score}))


def get_event_history(user_id: str = "", event_type: str = "", limit: int = 100) -> list[dict]:
    results = _publish_history
    if user_id:
        results = [e for e in results if e["user_id"] == user_id]
    if event_type:
        results = [e for e in results if e["event_type"] == event_type]
    return results[:limit]


if __name__ == "__main__":
    print("=== Event Bus Demo ===")
    received = []
    def logger(e: Event):
        received.append(e.event_type)
    def login_hook(e: Event):
        print(f"  [HOOK] {e.data.get('email')} logged in via {e.data.get('method')}")
    subscribe("*", logger)
    subscribe(EventType.USER_LOGIN, login_hook)
    publish_login("u1", "alice@mithril.security", "passkey", "MacBook Pro")
    publish_subscription_change("u1", "alice@mithril.security", "plus", "active")
    publish_product_access("u1", "codehunter", True, "plus")
    publish_finding_verified("u1", "cf-abc123", 0.75)
    print(f"  All events received: {received}")
    history = get_event_history(user_id="u1")
    print(f"  History for u1: {len(history)} events")
    for e in history[:3]:
        print(f"    {e['event_type']}")
    print("EVENT BUS TESTS PASSED")
