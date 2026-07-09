"""
WARDEN — Main entry point.
Orchestrates: Config → Collector → RuleEngine → Alerter → API.
"""

from __future__ import annotations

import logging
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.collector.collector import EventCollector, NormalizedEvent
from src.config.config import Config
from src.rules.engine import RuleEngine, make_alert
from src.alerter.alerter import Alerter, make_alert as make_alerter_payload


# ─── Logging ───────────────────────────────────────────────────

def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(name)-20s %(levelname)-8s %(message)s",
        handlers=[logging.StreamHandler()],
    )


# ─── Signal handler ────────────────────────────────────────────

_running = True

def _signal_handler(signum: int, frame) -> None:
    global _running
    _running = False
    logging.getLogger("warden").info("Received signal %d — shutting down", signum)


# ─── Agent ────────────────────────────────────────────────────

class WardenAgent:
    def __init__(self, config_path: str = "/etc/warden/config.yaml") -> None:
        self._config = Config(config_path)
        self._collector: Optional[EventCollector] = None
        self._engine: Optional[RuleEngine] = None
        self._alerter: Optional[Alerter] = None
        self._api_thread: Optional[threading.Thread] = None
        self._running = False
        self._state: Dict[str, Any] = {}

    def start(self) -> None:
        cfg = self._config.as_dict()

        log_level = cfg.get("warden", {}).get("log_level", "INFO")
        setup_logging(log_level)
        logger = logging.getLogger("warden")
        logger.info("Starting WARDEN agent...")

        # Resolve hostname
        hostname = cfg.get("warden", {}).get("hostname", "")
        if not hostname:
            hostname = socket.gethostname()
        logger.info("Hostname: %s", hostname)

        # ── Alerter ──────────────────────────────────────────
        self._alerter = Alerter(cfg)
        logger.info("Alerter initialized")

        # ── Rule Engine ──────────────────────────────────────
        rules_dir = cfg.get("rules", {}).get("rules_dir", "/opt/warden/rules")
        self._engine = RuleEngine(rules_dir=rules_dir)
        self._engine.load_rules()

        # Wire alerter callback
        def alert_callback(event: NormalizedEvent, rule: Any) -> None:
            payload = make_alerter_payload(event, rule)
            self._alerter.send(payload)

        self._engine.set_alert_callback(alert_callback)

        # ── Collector ────────────────────────────────────────
        def rules_callback(events: List[NormalizedEvent]) -> None:
            self._engine.match(events)

        self._collector = EventCollector(
            rules_callback=rules_callback,
            config=cfg,
        )

        # Bind state for API
        self._state = {
            "config": self._config,
            "collector": self._collector,
            "engine": self._engine,
            "alerter": self._alerter,
            "hostname": hostname,
        }

        # ── API Server ───────────────────────────────────────
        api_host = cfg.get("api", {}).get("host", "0.0.0.0")
        api_port = cfg.get("api", {}).get("port", 9000)

        def api_runner() -> None:
            from src.api.main import app, bind_state
            import uvicorn
            bind_state(self._state)
            uvicorn.run(app, host=api_host, port=api_port, log_level="info")

        self._api_thread = threading.Thread(target=api_runner, daemon=True)
        self._api_thread.start()
        logger.info("API server started on %s:%s", api_host, api_port)

        # ── Start collector ──────────────────────────────────
        self._collector.start()
        self._running = True
        logger.info("WARDEN agent running")

    def stop(self) -> None:
        logger = logging.getLogger("warden")
        self._running = False
        if self._collector:
            self._collector.stop()
        logger.info("WARDEN agent stopped")

    def run(self) -> None:
        global _running
        signal.signal(signal.SIGTERM, _signal_handler)
        signal.signal(signal.SIGINT, _signal_handler)

        self.start()

        while _running:
            # Check for config reload
            if self._config.reload_if_changed():
                logging.getLogger("warden").info("Config hot-reloaded")

            # Reload rules if stale
            if self._engine and self._engine.reload_if_stale():
                logging.getLogger("warden").info("Rules hot-reloaded")

            time.sleep(5)

        self.stop()


# ─── CLI ─────────────────────────────────────────────────────

def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="WARDEN — Endpoint Activity Response & Detection Engine")
    parser.add_argument(
        "--config",
        default="/etc/warden/config.yaml",
        help="Path to config.yaml",
    )
    args = parser.parse_args()

    agent = WardenAgent(config_path=args.config)
    agent.run()


if __name__ == "__main__":
    main()