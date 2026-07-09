# ForgeBench File Scanner
"""
Scans directories, GitHub repos, or individual files for anti-patterns.
Supports file extension filtering and recursive traversal.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Generator, Iterator

DEFAULT_EXTENSIONS = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".cs", ".c", ".cpp", ".h"}
DEFAULT_EXCLUDE = {"node_modules", "__pycache__", ".git", "venv", ".venv", ".pytest_cache", "build", "dist", ".tox", ".mypy_cache", ".ruff_cache", "vendor", "target", "site-packages"}


class ScanError(Exception):
    """Raised when scanning fails."""
    pass


def _is_github_url(path: str) -> bool:
    return bool(re.match(r"^https?://github\.com/[\w\-.]+/[\w\-.]+(?:\.git)?/?$", path))


def _clone_github(url: str) -> Path:
    """Clone a GitHub repo to a temp directory. Returns temp dir path."""
    temp_dir = Path(tempfile.mkdtemp(prefix="forgebench_"))
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", "--filter=blob:none", url, str(temp_dir)],
            check=True,
            capture_output=True,
            timeout=120,
        )
        return temp_dir
    except subprocess.CalledProcessError as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise ScanError(f"Git clone failed: {e.stderr.decode() if e.stderr else str(e)}") from e
    except FileNotFoundError:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise ScanError("git is not installed. Install git to scan GitHub repos.") from None
    except subprocess.TimeoutExpired:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise ScanError("Git clone timed out after 120s") from None


def _iter_files(
    root: Path,
    extensions: set[str] | None = None,
    exclude_patterns: set[str] | None = None,
) -> Generator[Path, None, None]:
    """Yield file paths recursively, skipping excluded dirs and non-matching extensions."""
    extensions = extensions or DEFAULT_EXTENSIONS
    exclude_patterns = exclude_patterns or DEFAULT_EXCLUDE

    for p in root.rglob("*"):
        if p.is_dir():
            if any(ex in p.parts for ex in exclude_patterns):
                continue
            continue
        if p.is_file():
            binary_exts = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".svg", ".pdf", ".zip", ".tar", ".gz", ".ttf", ".woff", ".woff2", ".eot", ".mp3", ".mp4", ".avi", ".mov", ".exe", ".dll", ".so", ".dylib"}
            if p.suffix.lower() in binary_exts:
                continue
            if p.suffix.lower() not in extensions:
                continue
            yield p


def _read_file(path: Path) -> tuple[str, bool]:
    """Read file content. Returns (content, was_binary)."""
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
        return text, False
    except (UnicodeDecodeError, ValueError):
        pass
    except FileNotFoundError:
        raise ScanError(f"File not found: {path}") from None

    try:
        text = path.read_text(encoding="latin-1", errors="strict")
        return text, False
    except Exception:
        pass

    return "", True


class DirectoryScanner:
    def __init__(
        self,
        extensions: set[str] | None = None,
        exclude_patterns: set[str] | None = None,
    ):
        self.extensions = extensions or DEFAULT_EXTENSIONS
        self.exclude_patterns = exclude_patterns or DEFAULT_EXCLUDE

    def scan_path(self, path: Path) -> Generator[tuple[Path, str], None, None]:
        """Yield (file_path, content) for all scannable files in path."""
        if path.is_file():
            content, was_binary = _read_file(path)
            if not was_binary:
                yield path, content
        elif path.is_dir():
            for fp in _iter_files(path, self.extensions, self.exclude_patterns):
                content, was_binary = _read_file(fp)
                if not was_binary:
                    yield fp, content

    def scan(
        self,
        target: str | Path,
    ) -> Iterator[tuple[Path, str, Path | None]]:
        """
        Scan a local path, directory, or GitHub URL.
        Yields (resolved_path, content, temp_dir_for_cleanup).
        temp_dir is None for local files, a Path for GitHub clones (caller must clean up).
        """
        target_str = str(target)
        temp_dir: Path | None = None

        if _is_github_url(target_str):
            temp_dir = _clone_github(target_str)
            for fp, content in self.scan_path(temp_dir):
                yield fp, content, temp_dir
            return

        path = Path(target_str).expanduser().resolve()
        if not path.exists():
            raise ScanError(f"Path does not exist: {path}")

        if path.is_file():
            content, was_binary = _read_file(path)
            if not was_binary:
                yield path, content, None
        elif path.is_dir():
            for fp, content in self.scan_path(path):
                yield fp, content, None


@dataclass
class ScanJob:
    job_id: str
    target: str
    source_type: str
    status: str
    created_at: float
    started_at: float | None = None
    completed_at: float | None = None
    error_message: str | None = None
    temp_dir: Path | None = None

    @property
    def duration_ms(self) -> int | None:
        if self.started_at and self.completed_at:
            return int((self.completed_at - self.started_at) * 1000)
        return None


@dataclass
class CodeFile:
    path: Path
    content: str
    extension: str