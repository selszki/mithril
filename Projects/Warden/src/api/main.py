"""WARDEN - FastAPI REST API for monitoring and control."""

from __future__ import annotations

import logging
import time
import uuid
import os
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, Depends
from fastapi.middleware.cors import CORSMiddleware

from config.config import Config
from collector.collector import Collector
from rules.engine import RuleEngine
from alerter.alerter import Alerter
from events import Event, EventType, ProbeType
from api.models import (
    AgentStats,
    ConfigReloadRequest,
    ConfigReloadResponse,
    Event as APIEvent,
    EventsResponse,
    HealthResponse,
    RuleStats,
    StatsResponse,
)
from .auth import get_api_key


logger = logging.getLogger(__name__)


# Global state (will be initialized on startup)
collector: Optional[Collector] = None
rule_engine: Optional[RuleEngine] = None
alerter: Optional[Alerter] = None
config: Optional[Config] = None
start_time: float = time.time()
rule_trigger_counts: dict[str, int] = {}
last_rule_trigger: dict[str, datetime] = {}


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    global collector, rule_engine, alerter, config, start_time
    
    app = FastAPI(
        title="WARDEN",
        description="Self-hosted eBPF Host Intrusion Detection System",
        version="1.0.0",
    )
    
    # CORS middleware — allow env-driven allowlist; default to dev origins only.
    _warden_origins = os.environ.get("WARDEN_ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:5173,http://127.0.0.1:3000,http://127.0.0.1:5173").split(",")
    _warden_origins = [o.strip() for o in _warden_origins if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_warden_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Requested-With"],
        max_age=600,
    )
    
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Application lifespan handler."""
        global collector, rule_engine, alerter, config, start_time
        
        # Initialize config
        config = Config()
        config.load()
        
        # Configure logging
        log_config = config.get_log_config()
        logging.basicConfig(
            level=getattr(logging, log_config.get("level", "INFO")),
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        )
        
        # Initialize rule engine
        warden_config = config.get_warden_config()
        rules_dir = warden_config.get("rules_dir", "/etc/warden/rules")
        rule_engine = RuleEngine(rules_dir=rules_dir)
        rule_engine.load_rules()
        
        # Initialize alerter
        alert_config = config.get_alert_config()
        alerter = Alerter(alert_config)
        
        # Initialize collector (with graceful fallback if BCC not available)
        bpf_programs = {
            "syscall_tracer": "/opt/warden/ebpf/syscall_tracer.c",
            "network_tracer": "/opt/warden/ebpf/network_tracer.c",
        }
        buffer_size = warden_config.get("buffer_size", 4096)
        flush_interval = warden_config.get("flush_interval", 5)
        
        try:
            collector = Collector(
                bpf_programs=bpf_programs,
                buffer_size=buffer_size,
                flush_interval=flush_interval,
            )
            
            # Register event handler for rule matching
            def on_event(event: Event) -> None:
                if rule_engine:
                    matches = rule_engine.match_event(event)
                    for match in matches:
                        if alerter:
                            alerter.alert(match)
                        rule_id = match.rule.id
                        rule_trigger_counts[rule_id] = rule_trigger_counts.get(rule_id, 0) + 1
                        last_rule_trigger[rule_id] = match.timestamp
            
            collector.register_event_handler(on_event)
            collector.start()
        except RuntimeError as e:
            if "BCC not installed" in str(e):
                logger.warning("BCC not available, running in simulation mode")
                collector = None
            else:
                raise
        
        start_time = time.time()
        logger.info("WARDEN API started")
        
        yield
        
        # Shutdown
        if collector:
            collector.stop()
        logger.info("WARDEN API stopped")
    
    app.router.lifespan_context = lifespan
    
    # ========== Endpoints ==========
    
    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        """Health check endpoint."""
        global collector, start_time
        
        active_probes = []
        if collector and collector.is_running:
            stats = collector.get_stats()
            active_probes = stats.get("active_probes", [])
        
        return HealthResponse(
            status="healthy",
            version="1.0.0",
            uptime_seconds=time.time() - start_time,
            active_probes=active_probes,
        )
    
    @app.get("/events", response_model=EventsResponse)
    async def list_events(
        limit: int = Query(100, ge=1, le=1000, description="Maximum events to return"),
        offset: int = Query(0, ge=0, description="Offset for pagination"),
        event_type: Optional[str] = Query(None, description="Filter by event type"),
        severity: Optional[str] = Query(None, description="Filter by severity"),
        probe_type: Optional[str] = Query(None, description="Filter by probe type"),
    user: dict = Depends(get_api_key)) -> EventsResponse:
        """List recent events."""
        global collector
        
        events = []
        if collector:
            raw_events = collector.get_events(limit=limit + offset)
            events = raw_events[offset:offset + limit] if offset else raw_events[:limit]
        else:
            # Return empty in simulation mode
            events = []
        
        # Convert to API models
        api_events = []
        for event in events:
            # Filter by event type
            if event_type and event.event_type.value != event_type:
                continue
            # Filter by severity
            if severity and event.severity != severity:
                continue
            # Filter by probe type
            if probe_type and event.probe_type.value != probe_type:
                continue
            
            api_events.append(APIEvent(
                id=event.id or str(uuid.uuid4()),
                timestamp=event.timestamp,
                probe_type=event.probe_type.value if hasattr(event.probe_type, 'value') else str(event.probe_type),
                event_type=event.event_type.value if hasattr(event.event_type, 'value') else str(event.event_type),
                severity=event.severity,
                pid=event.pid,
                ppid=event.ppid,
                uid=event.uid,
                cwd=event.cwd,
                filename=event.filename,
                dest_ip=event.dest_ip,
                dest_port=event.dest_port,
                syscall=event.syscall,
                args=event.args,
                matched_rules=event.matched_rules,
            ))
        
        return EventsResponse(
            events=api_events,
            total=len(api_events),
            limit=limit,
            offset=offset,
        )
    
    @app.get("/events/{event_id}", response_model=APIEvent)
    async def get_event(event_id: str, user: dict = Depends(get_api_key)) -> APIEvent:
        """Get a single event by ID."""
        global collector
        
        if not collector:
            raise HTTPException(status_code=404, detail="Event not found")
        
        events = collector.get_events(limit=10000)
        for event in events:
            if event.id == event_id:
                return APIEvent(
                    id=event.id or str(uuid.uuid4()),
                    timestamp=event.timestamp,
                    probe_type=event.probe_type.value if hasattr(event.probe_type, 'value') else str(event.probe_type),
                    event_type=event.event_type.value if hasattr(event.event_type, 'value') else str(event.event_type),
                    severity=event.severity,
                    pid=event.pid,
                    ppid=event.ppid,
                    uid=event.uid,
                    cwd=event.cwd,
                    filename=event.filename,
                    dest_ip=event.dest_ip,
                    dest_port=event.dest_port,
                    syscall=event.syscall,
                    args=event.args,
                    matched_rules=event.matched_rules,
                )
        
        raise HTTPException(status_code=404, detail="Event not found")
    
    @app.get("/stats", response_model=StatsResponse)
    async def get_stats(user: dict = Depends(get_api_key)) -> StatsResponse:
        """Get aggregate statistics."""
        global collector, rule_engine, rule_trigger_counts, last_rule_trigger
        
        # Agent stats
        agent_stats = AgentStats(
            uptime=time.time() - start_time,
            events_collected=0,
            events_per_second=0.0,
            active_probes=[],
            rules_loaded=0,
            memory_usage_mb=0.0,
        )
        
        if collector:
            c_stats = collector.get_stats()
            agent_stats = AgentStats(
                uptime=time.time() - start_time,
                events_collected=c_stats.get("events_collected_total", 0),
                events_per_second=c_stats.get("events_per_second", 0.0),
                active_probes=c_stats.get("active_probes", []),
                rules_loaded=len(rule_engine.rules) if rule_engine else 0,
                memory_usage_mb=0.0,  # Would need psutil for accurate measurement
            )
        
        # Top processes
        top_processes = []
        if collector:
            events = collector.get_events(limit=10000)
            process_counts: dict[int, int] = {}
            for event in events:
                process_counts[event.pid] = process_counts.get(event.pid, 0) + 1
            sorted_processes = sorted(process_counts.items(), key=lambda x: x[1], reverse=True)
            top_processes = [
                {"pid": pid, "count": count}
                for pid, count in sorted_processes[:10]
            ]
        
        # Top rules
        top_rules = []
        if rule_engine:
            for rule in rule_engine.rules:
                if rule.id in rule_trigger_counts:
                    top_rules.append(RuleStats(
                        rule_id=rule.id,
                        rule_name=rule.title,
                        trigger_count=rule_trigger_counts[rule.id],
                        last_triggered=last_rule_trigger.get(rule.id),
                    ))
            top_rules.sort(key=lambda x: x.trigger_count, reverse=True)
            top_rules = top_rules[:10]
        
        # Events by severity
        events_by_severity: dict[str, int] = {}
        if collector:
            events = collector.get_events(limit=10000)
            for event in events:
                events_by_severity[event.severity] = events_by_severity.get(event.severity, 0) + 1
        
        return StatsResponse(
            agent=agent_stats,
            top_processes=top_processes,
            top_rules=top_rules,
            events_by_severity=events_by_severity,
        )
    
    @app.post("/config/reload", response_model=ConfigReloadResponse)
    async def reload_config(request: ConfigReloadRequest, user: dict = Depends(get_api_key)) -> ConfigReloadResponse:
        """Reload rules without restart."""
        global rule_engine, config
        
        rules_reloaded = 0
        success = True
        message = ""
        
        if request.reload_rules:
            if rule_engine:
                rules_reloaded = rule_engine.load_rules()
                message += f"Reloaded {rules_reloaded} rules. "
            else:
                success = False
                message += "Rule engine not initialized. "
        
        if request.reload_config:
            if config:
                config.load()
                message += "Configuration reloaded."
            else:
                success = False
                message += "Config not initialized."
        
        return ConfigReloadResponse(
            success=success,
            rules_reloaded=rules_reloaded,
            message=message.strip(),
        )
    
    return app


# Create the app instance
app = create_app()


def bind_state(
    new_collector: Optional[Collector] = None,
    new_rule_engine: Optional[RuleEngine] = None,
    new_alerter: Optional[Alerter] = None,
    new_config: Optional[Config] = None,
) -> None:
    """Inject already-initialized components from the WardenAgent runtime.

    Called by ``src.main.WardenAgent.run()`` after it has constructed the
    collector / rule engine / alerter. Without this, the API serves a
    fresh ``create_app()`` with everything set to ``None``.
    """
    global collector, rule_engine, alerter, config
    if new_collector is not None:
        collector = new_collector
    if new_rule_engine is not None:
        rule_engine = new_rule_engine
    if new_alerter is not None:
        alerter = new_alerter
    if new_config is not None:
        config = new_config
