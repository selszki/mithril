#!/usr/bin/env python3
"""RedFlag CLI entry point — invoked via `python -m src` or `redflag` script."""
import sys
import os

# Ensure src/ is on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from cli import main as _main

if __name__ == "__main__":
    _main()
