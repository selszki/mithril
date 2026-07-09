#!/usr/bin/env python3
"""
RedFlag Logging Configuration
Centralized structured logging for all RedFlag modules.
Uses standard library logging with JSON formatting for production,
 plaintext for development.
"""
import logging
import os
import sys
import json
from datetime import datetime, timezone
from typing import Literal

# ── Log Levels ──────────────────────────────────────────────────────────────
# DEBUG: raw scanner output, fingerprinting, circuit breaker events
# INFO:  scan starts/completes, alert lifecycle, scan results
# WARNING: recoverable issues (API key missing, rate limit, timeout)
# ERROR:  scan failures after retries, database errors
# CRITICAL: circuit breaker open, service degraded

# ── Environment ────────────────────────────────────────────────────────────
_env = "dev"  # default; updated by configure()
_prod = False


def configure(level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO") -> None:
    global _env, _prod
    _env = "prod" if _prod else "dev"
    _configure_internal(level)


class JSONFormatter(logging.Formatter):
    """Formats log records as structured JSON — one object per line."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        obj = {
            "ts": ts,
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        # Include exception info if present
        if record.exc_info and record.exc_info[0]:
            obj["exc"] = self.formatException(record.exc_info)
        # Include extra fields (scan_id, domain, email, etc.)
        if hasattr(record, "__dict__"):
            for key, val in record.__dict__.items():
                if key not in (
                    "name", "msg", "args", "created", "filename", "funcName",
                    "levelname", "levelno", "lineno", "module", "msecs",
                    "pathname", "process", "processName", "thread", "threadName",
                    "exc_info", "exc_text", "stack_info", "message",
                ):
                    if val is not None and val != "":
                        obj[key] = val
        return json.dumps(obj, default=str)


_plainFormatter = logging.Formatter(
    "%(asctime)s.%(msecs)03d │ %(levelname)-8s │ %(name)s │ %(message)s",
    datefmt="%H:%M:%S",
)


def _configure_internal(level: str) -> None:
    root = logging.getLogger("redflag")
    root.setLevel(getattr(logging, level))
    root.handlers.clear()

    # Always write to stderr
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_plainFormatter if _env == "dev" else JSONFormatter())
    root.addHandler(handler)

    # Also log to file in production
    if _env == "prod":
        import pathlib
        log_dir = pathlib.Path(os.environ.get("REDFLAG_LOG_DIR", "/tmp"))
        fh = logging.FileHandler(log_dir / "redflag.log")
        fh.setFormatter(JSONFormatter())
        fh.setLevel(logging.DEBUG)
        root.addHandler(fh)


# ── Module-level get_logger() factory ──────────────────────────────────────
def get_logger(name: str) -> logging.Logger:
    """
    Return a logger for the given name.
    e.g. get_logger("redflag.scanners.dns") → logger "redflag.scanners.dns"
    """
    return logging.getLogger(f"redflag.{name}")
