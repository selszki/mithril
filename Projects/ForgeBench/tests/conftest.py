# pytest configuration for ForgeBench
import sys
from pathlib import Path

# Point to Projects/ForgeBench/src so "from scanner.forge_scanner import ..." resolves
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
