"""
WARDEN — Main entry point.

The runtime is built around a FastAPI app whose ``lifespan`` handler is the
authoritative initialization path: it loads config, instantiates the
collector / rule engine / alerter, starts the collector, and arranges graceful
shutdown.

This module's job is to (a) configure logging, (b) install signal handlers,
and (c) hand control to uvicorn running the app. Keeping a separate
``WardenAgent`` orchestration class was the source of repeated import and
API-surface bugs (Collector signature mismatch, Alerter.alert vs .send,
missing Config.as_dict, etc.) — the lifespan path below is the supported one.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from pathlib import Path

# Add src to sys.path so `api.main`, `config.config`, etc. resolve when this
# module is invoked directly (``python -m src.main``) and not as a package.
_SRC = Path(__file__).resolve().parent
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


def setup_logging(level: str = "INFO") -> None:
    """Configure root logging once at process start."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(name)-20s %(levelname)-8s %(message)s",
        handlers=[logging.StreamHandler()],
    )


def install_signal_handlers() -> None:
    """Install SIGINT/SIGTERM handlers that let the FastAPI lifespan run its
    shutdown path cleanly."""
    def _handler(signum: int, _frame) -> None:
        logging.getLogger("warden").info("Received signal %d — initiating shutdown", signum)
        # Re-raise via KeyboardInterrupt so uvicorn runs its graceful shutdown
        raise KeyboardInterrupt(signum)

    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="WARDEN — Endpoint Activity Response & Detection Engine"
    )
    parser.add_argument(
        "--config",
        default=os.environ.get("WARDEN_CONFIG", "/etc/warden/config.yaml"),
        help="Path to config.yaml",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("WARDEN_API_HOST", "127.0.0.1"),
        help="API bind host (default 127.0.0.1; use 0.0.0.0 only behind a trusted proxy)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("WARDEN_API_PORT", "9000")),
        help="API bind port",
    )
    args = parser.parse_args()

    setup_logging(os.environ.get("WARDEN_LOG_LEVEL", "INFO"))
    install_signal_handlers()

    # Export config path so the API lifespan picks it up.
    os.environ["WARDEN_CONFIG"] = args.config

    import uvicorn

    from api.main import app  # noqa: E402  (sys.path adjusted above)

    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level=os.environ.get("WARDEN_LOG_LEVEL", "info").lower(),
    )


if __name__ == "__main__":
    main()
