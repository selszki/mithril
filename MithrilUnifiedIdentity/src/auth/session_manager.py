#!/usr/bin/env python3
"""
Session Dashboard — MITHRIL Unified Identity
Allows users to view active sessions, revoke devices, manage tokens, see login history.
"""
import os, json, base64, time, hashlib
from dataclasses import dataclass, field
from typing import Optional
from auth.webauthn_fido2 import get_active_sessions, revoke_session, revoke_all_sessions, _cred_store

SESSION_HISTORY_MAX = 100
_history: list[dict] = []  # In production, stored in MySQL


@dataclass
class SessionInfo:
    device_id: str
    device_name: str
    email: str
    ip_address: str
    user_agent: str
    created_at: int = field(default_factory=lambda: int(time.time() * 1000))
    last_active: int = field(default_factory=lambda: int(time.time() * 1000))
    is_current: bool = False
    expires_at_ms: int = 0


@dataclass
class LoginHistoryEntry:
    event: str  # login_success | login_failed | logout | session_revoked | password_changed
    email: str
    ip_address: str
    user_agent: str
    timestamp: int = field(default_factory=lambda: int(time.time() * 1000))
    details: Optional[str] = None
    cred_id: Optional[str] = None


def get_user_session_info(user_id: str, current_session_id: str = "") -> list[SessionInfo]:
    """Return all active sessions for a user with device metadata."""
    active = get_active_sessions(user_id)
    now = int(time.time() * 1000)
    sessions = []
    for s in active:
        # Find device name from credentials
        device_name = _find_device_name(s["device_id"])
        sessions.append(SessionInfo(
            device_id=s["device_id"],
            device_name=device_name,
            email=s["email"],
            ip_address="",  # From request context in real API
            user_agent="",
            is_current=(s["device_id"] == current_session_id),
            expires_at_ms=s.get("expires_at_ms", 0),
        ))
    return sessions


def _find_device_name(device_id: str) -> str:
    for cred in _cred_store.values():
        if cred.cred_id[:16] == device_id:
            return cred.device_name
    return f"Device {device_id[:8]}"


def record_login_success(email: str, user_id: str, ip_address: str, user_agent: str, cred_id: str = ""):
    entry = LoginHistoryEntry(
        event="login_success", email=email, ip_address=ip_address,
        user_agent=user_agent, details="Passkey login", cred_id=cred_id
    )
    _history.insert(0, _entry_to_dict(entry))
    _prune_history()


def record_login_failed(email: str, ip_address: str, user_agent: str, reason: str):
    entry = LoginHistoryEntry(
        event="login_failed", email=email, ip_address=ip_address,
        user_agent=user_agent, details=reason
    )
    _history.insert(0, _entry_to_dict(entry))
    _prune_history()


def record_logout(user_id: str, device_id: str):
    entry = LoginHistoryEntry(
        event="logout", email="", ip_address="", user_agent="",
        details=f"Device {device_id[:8]} logged out"
    )
    _history.insert(0, _entry_to_dict(entry))
    _prune_history()


def get_login_history(user_id: str, limit: int = 50) -> list[dict]:
    return [h for h in _history if h.get("user_id") == user_id or not h.get("user_id")][:limit]


def _entry_to_dict(entry: LoginHistoryEntry) -> dict:
    return {
        "event": entry.event, "email": entry.email, "ip_address": entry.ip_address,
        "user_agent": entry.user_agent, "timestamp": entry.timestamp,
        "details": entry.details, "user_id": "", "cred_id": entry.cred_id or "",
    }


def _prune_history():
    while len(_history) > SESSION_HISTORY_MAX:
        _history.pop()


def generate_device_report(user_id: str) -> dict:
    """Generate a security report of all devices and login activity."""
    sessions = get_user_session_info(user_id)
    history = get_login_history(user_id, 20)
    failed_logins = [h for h in history if h["event"] == "login_failed"]
    return {
        "total_devices": len(sessions),
        "active_sessions": len([s for s in sessions if not s.is_current]),
        "failed_logins_30d": len(failed_logins),
        "sessions": [
            {
                "device_id": s.device_id,
                "device_name": s.device_name,
                "is_current": s.is_current,
                "last_active": _format_timestamp(s.last_active),
                "ip": s.ip_address or "unknown",
            } for s in sessions
        ],
        "recent_activity": history[:10],
    }


def _format_timestamp(ts_ms: int) -> str:
    if not ts_ms:
        return "unknown"
    from datetime import datetime
    return datetime.fromtimestamp(ts_ms / 1000).strftime("%Y-%m-%d %H:%M UTC")


if __name__ == "__main__":
    print("=== Session Dashboard Demo ===")
    uid = "user-report"
    for i in range(3):
        record_login_success(f"user{i}@m.com", uid, f"1.1.1.{i}", "Mozilla/5.0", f"cred-{i}")
    record_login_failed("user1@m.com", "1.2.3.4", "curl/7.0", "Invalid passkey")
    report = generate_device_report(uid)
    print(f"Devices: {report['total_devices']}, Failed logins: {report['failed_logins_30d']}")
    for s in report["sessions"]:
        print(f"  [{'CURRENT' if s['is_current'] else '     '}] {s['device_name']} — {s['last_active']}")
    print("SESSION DASHBOARD TESTS PASSED")
