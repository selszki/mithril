#!/usr/bin/env python3
"""
RedFlag GitHub Client — Authenticated GitHub API client for repo indexing.
Fetches file trees, downloads contents, filters by license.
"""
import os, re, hashlib
from typing import Optional
from dataclasses import dataclass

from logging_config import get_logger
log = get_logger("github.client")


@dataclass
class RepoFile:
    path: str
    content: str
    language: str
    size_bytes: int
    sha: str


class GitHubClient:
    """
    Authenticated GitHub API client.
    Uses GITHUB_TOKEN from environment for API calls.
    Falls back to unauthenticated if no token (rate-limited).
    """

    BASE_URL = "https://api.github.com"

    # File size limit for indexing (100KB)
    MAX_FILE_SIZE = 100 * 1024

    # Binary file extensions to skip
    SKIP_EXTENSIONS = {
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz",
        ".exe", ".dll", ".so", ".dylib", ".class",
        ".mp3", ".mp4", ".wav", ".avi", ".mov",
        ".ttf", ".otf", ".woff", ".woff2",
        ".lock", ".sum",
    }

    # Language detection from extension
    EXT_LANGUAGE_MAP = {
        ".py": "python", ".rs": "rust", ".go": "go",
        ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
        ".jsx": "javascript", ".java": "java", ".c": "c",
        ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp",
        ".h": "c", ".hpp": "cpp", ".cs": "csharp",
        ".rb": "ruby", ".php": "php", ".swift": "swift",
        ".kt": "kotlin", ".scala": "scala", ".lua": "lua",
        ".sh": "shell", ".bash": "shell", ".zsh": "shell",
        ".yaml": "yaml", ".yml": "yaml", ".toml": "toml",
        ".json": "json", ".xml": "xml", ".html": "html",
        ".css": "css", ".scss": "scss", ".sql": "sql",
        ".md": "markdown", ".rst": "rst",
    }

    def __init__(self, token: Optional[str] = None):
        self.token = token or os.environ.get("GITHUB_TOKEN", "")
        self._session = None

    @property
    def headers(self) -> dict:
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "MITHRIL-RedFlag/1.0",
        }
        if self.token:
            headers["Authorization"] = f"token {self.token}"
        return headers

    def _get(self, url: str) -> dict:
        """Make a GET request to the GitHub API."""
        import urllib.request, json
        req = urllib.request.Request(url, headers=self.headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())

    def get_repo(self, owner: str, repo: str) -> dict:
        """Get repo metadata."""
        return self._get(f"{self.BASE_URL}/repos/{owner}/{repo}")

    def get_tree(self, owner: str, repo: str, ref: str = "main") -> list[dict]:
        """Get full file tree for a repo via Git Trees API."""
        # Get repo to find default branch
        try:
            repo_data = self._get(f"{self.BASE_URL}/repos/{owner}/{repo}")
            default_branch = repo_data.get("default_branch", "main")
        except Exception:
            default_branch = ref

        # Fetch full tree
        url = f"{self.BASE_URL}/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"
        data = self._get(url)
        return data.get("tree", [])

    def get_file_content(self, owner: str, repo: str, path: str, ref: str = "main") -> Optional[str]:
        """Download file content. Returns None if binary or too large."""
        url = f"{self.BASE_URL}/repos/{owner}/{repo}/contents/{path}?ref={ref}"
        try:
            data = self._get(url)
            if isinstance(data, dict) and "content" in data:
                import base64
                content = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
                size = data.get("size", len(content))
                if size > self.MAX_FILE_SIZE:
                    return None
                return content
        except Exception:
            pass
        return None

    def get_readme(self, owner: str, repo: str) -> Optional[str]:
        """Get README content for a repo."""
        try:
            data = self._get(f"{self.BASE_URL}/repos/{owner}/{repo}/readme")
            if isinstance(data, dict) and "content" in data:
                import base64
                return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        except Exception:
            pass
        return None

    def list_repos(self, owner: str, page: int = 1, per_page: int = 30) -> list[dict]:
        """List repos for an owner/user."""
        return self._get(f"{self.BASE_URL}/users/{owner}/repos?page={page}&per_page={per_page}")

    def search_repos(self, query: str, language: Optional[str] = None, page: int = 1) -> list[dict]:
        """Search repos by query. Optionally filter by language."""
        q = query
        if language:
            q += f" language:{language}"
        url = f"{self.BASE_URL}/search/repositories?q={q}&page={page}&per_page=30&sort=stars&order=desc"
        data = self._get(url)
        return data.get("items", [])

    def should_index_file(self, path: str, size: int = 0) -> bool:
        """Decide whether a file should be indexed."""
        if size > self.MAX_FILE_SIZE:
            return False
        ext = os.path.splitext(path)[1].lower()
        if ext in self.SKIP_EXTENSIONS:
            return False
        if any(part.startswith(".") for part in path.split("/")):
            return False
        if any(part in {"node_modules", "vendor", "__pycache__", "dist", "build",
                        "target", ".git", "venv", ".venv", "env"}
                   for part in path.split("/")):
            return False
        return True

    def detect_language(self, path: str) -> Optional[str]:
        """Detect language from file extension."""
        ext = os.path.splitext(path)[1].lower()
        return self.EXT_LANGUAGE_MAP.get(ext)


class LicenseFilter:
    """Filters repos by permissive open-source licenses."""

    PERMISSIVE_LICENSES = {
        "mit", "apache-2.0", "apache-2", "bsd-2-clause", "bsd-3-clause",
        "bsd-2", "bsd-3", "cc0-1.0", "cc0", "unlicense",
        "mpl-2.0", "mpl", "isc", "wtfpl", "zlib",
    }

    @staticmethod
    def is_permissive(license_spdx: Optional[str]) -> bool:
        if not license_spdx:
            return False
        return license_spdx.lower().strip() in LicenseFilter.PERMISSIVE_LICENSES


def parse_github_url(url: str) -> Optional[tuple[str, str]]:
    """Parse a GitHub URL into (owner, repo)."""
    patterns = [
        r"github\.com/([^/]+)/([^/]+?)(?:\.git)?(?:/.*)?$",
        r"github\.com/([^/]+)/([^/]+)$",
    ]
    for pattern in patterns:
        m = re.search(pattern, url)
        if m:
            return m.group(1), m.group(2)
    return None


if __name__ == "__main__":
    client = GitHubClient()
    # Smoke test: fetch MITHRIL info
    try:
        info = client.get_repo("mithril-security", "redflag")
        log(f"=== GitHubClient smoke test ===")
        log(f"  Repo: {info.get('full_name')}")
        log(f"  Stars: {info.get('stargazers_count')}")
        log(f"  License: {info.get('license', {}).get('spdx_id')}")
    except Exception as e:
        log(f"  (Could not reach GitHub: {e})")