#!/usr/bin/env python3
"""
Sentinel Smoke Tests — Normalizer + Storage
"""
import pytest, sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datetime import datetime, timezone
from shared.models import OCSFEvent, Actor, NetworkEndpoint, LogSourceType, Severity, OCSFClassUID
from normalizer.normalizer import normalize
from storage.sqlite_backend import init_db, ingest_event, ingest_batch, get_dashboard_stats


class TestNormalizer:
    """OCSF normalization from raw log formats."""

    def test_nginx_access_log(self):
        line = '94.102.49.190 - - [10/Oct/2025:13:55:36 +0000] "GET /api/user HTTP/1.1" 200 1826 "https://example.com" "Mozilla/5.0"'
        ev = normalize(line, LogSourceType.NGINX, "testnginx01")
        assert ev is not None
        assert ev.class_uid == OCSFClassUID.HTTP_REQUEST
        assert ev.src_endpoint.ip == "94.102.49.190"
        assert ev.status == "success"

    def test_nginx_404(self):
        line = '94.102.49.190 - - [10/Oct/2025:13:55:36 +0000] "GET /admin/config HTTP/1.1" 404 0 "-" "-"'
        ev = normalize(line, LogSourceType.NGINX, "testnginx01")
        assert ev is not None
        assert ev.status == "failure"
        assert ev.status_code == "404"

    def test_nginx_security_event(self):
        line = '94.102.49.190 - - [10/Oct/2025:13:55:36 +0000] "GET /admin/config HTTP/1.1" 403 0 "-" "-"'
        ev = normalize(line, LogSourceType.NGINX, "testnginx01")
        assert ev is not None
        assert ev.status == "failure"

    def test_github_audit(self):
        event = json.dumps({"action": "repo.create", "actor": "alice", "timestamp": "2025-01-01T00:00:00Z"})
        ev = normalize(event, LogSourceType.GITHUB_AUDIT, "ghub")
        assert ev is not None
        assert ev.class_uid == OCSFClassUID.FILE_ACTIVITY  # repo.create maps to FILE_ACTIVITY
        assert ev.actor.name == "alice"

    def test_cloudflare(self):
        event = json.dumps({"ClientIP": "1.2.3.4", "EdgeStartTimestamp": 1737152645123000000, "RequestMethod": "GET", "URI": "/admin", "EdgeResponseStatus": 200})
        ev = normalize(event, LogSourceType.CLOUDFLARE, "cf")
        assert ev is not None
        assert ev.src_endpoint.ip == "1.2.3.4"
        assert ev.event_type == "GET /admin"


class TestStorage:
    """SQLite storage operations."""

    def test_init_db(self, isolate_db):
        path = init_db(isolate_db)
        assert path == isolate_db
        stats = get_dashboard_stats(isolate_db)
        assert stats["events_24h"] == 0
        assert stats["active_sources"] == 0

    def test_ingest_single_event(self, isolate_db):
        init_db(isolate_db)
        ev = OCSFEvent(
            uid="evt-001", record_index=0,
            time=datetime.now(timezone.utc),
            category_uid=4, class_uid=2004,
            severity_id=1, severity="Low",
            source="testsrc", source_name="testhost",
            source_type=LogSourceType.NGINX.value,
            source_module="test",
            event_type="HTTP_REQUEST",
            status="success",
        )
        ok = ingest_event(ev, isolate_db)
        assert ok is True

    def test_ingest_batch(self, isolate_db):
        init_db(isolate_db)
        events = [
            OCSFEvent(
                uid=f"evt-{i:03d}", record_index=i,
                time=datetime.now(timezone.utc),
                category_uid=4, class_uid=2004,
                severity_id=1, severity="Low",
                source="batchsrc", source_name="batchhost",
                source_type=LogSourceType.NGINX.value,
                source_module="batch",
                event_type="HTTP_REQUEST",
                status="success",
            )
            for i in range(5)
        ]
        count = ingest_batch(events, isolate_db)
        assert count == 5

    def test_dashboard_stats(self, isolate_db):
        init_db(isolate_db)
        stats = get_dashboard_stats(isolate_db)
        assert "events_24h" in stats
        assert "active_sources" in stats
        assert "open_alerts" in stats
        assert "severity_breakdown" in stats


class TestModels:
    """Pydantic model serialization."""

    def test_ocsf_event_json(self):
        ev = OCSFEvent(
            uid="test-001", record_index=0,
            time=datetime.now(timezone.utc),
            category_uid=4, class_uid=2004,
            severity_id=1, severity="Low",
            source="test", source_name="testhost",
            source_type=LogSourceType.NGINX.value,
            source_module="test",
            event_type="HTTP_REQUEST",
            status="success",
            actor=Actor(name="alice", ip="1.2.3.4"),
            src_endpoint=NetworkEndpoint(ip="1.2.3.4", port=8080),
        )
        j = ev.model_dump_json()
        assert "alice" in j
        assert "1.2.3.4" in j
        parsed = OCSFEvent.model_validate_json(j)
        assert parsed.actor.name == "alice"
        assert parsed.src_endpoint.ip == "1.2.3.4"
