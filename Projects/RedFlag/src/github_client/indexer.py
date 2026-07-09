#!/usr/bin/env python3
"""
RedFlag Repo Indexer — Fetches repos and indexes code into the reference DB.
"""
import os, time
from typing import Optional
from dataclasses import dataclass

from .client import GitHubClient, LicenseFilter, parse_github_url, RepoFile
from ..codereview.reference_db.chroma_store import ChromaStore, ReferencePattern
from logging_config import get_logger
log = get_logger("github.indexer")


@dataclass
class IndexResult:
    repo: str
    indexed_files: int
    skipped_files: int
    total_bytes: int
    duration_sec: float
    errors: list[str]


class RepoIndexer:
    """
    Fetches repository contents and indexes code files into the ChromaDB reference store.
    Filters by license (permissive only), file size, and extension.
    """

    def __init__(self, client: Optional[GitHubClient] = None, store: Optional[ChromaStore] = None):
        self.client = client or GitHubClient()
        self.store = store or ChromaStore()

    def index_repo(
        self,
        owner: str,
        repo: str,
        ref: str = "main",
        max_files: int = 200,
        language_filter: Optional[str] = None,
    ) -> IndexResult:
        """
        Index a single repository into the reference DB.
        Returns an IndexResult summary.
        """
        start = time.time()
        indexed = 0
        skipped = 0
        total_bytes = 0
        errors = []

        # Check license
        try:
            repo_info = self.client.get_repo(owner, repo)
            license_spdx = repo_info.get("license", {}).get("spdx_id")
            if not LicenseFilter.is_permissive(license_spdx):
                return IndexResult(
                    repo=f"{owner}/{repo}",
                    indexed_files=0, skipped_files=0, total_bytes=0,
                    duration_sec=round(time.time() - start, 2),
                    errors=[f"Repo licensed under '{license_spdx}' — skipping (not permissive)"],
                )
        except Exception as e:
            errors.append(f"Could not fetch repo info: {e}")

        # Get file tree
        try:
            tree = self.client.get_tree(owner, repo, ref)
        except Exception as e:
            errors.append(f"Could not fetch tree: {e}")
            return IndexResult(
                repo=f"{owner}/{repo}", indexed_files=0, skipped_files=0,
                total_bytes=0, duration_sec=round(time.time() - start, 2),
                errors=errors,
            )

        patterns = []
        for entry in tree:
            if entry.get("type") != "blob":
                continue
            if indexed >= max_files:
                break

            path = entry.get("path", "")
            size = entry.get("size", 0)

            if not self.client.should_index_file(path, size):
                skipped += 1
                continue

            lang = self.client.detect_language(path)
            if lang is None:
                skipped += 1
                continue

            if language_filter and lang != language_filter:
                skipped += 1
                continue

            # Download content
            try:
                content = self.client.get_file_content(owner, repo, path, ref)
                if content is None:
                    skipped += 1
                    continue
                if not content.strip():
                    skipped += 1
                    continue

                total_bytes += len(content.encode())

                pattern = ReferencePattern(
                    id="",  # let ChromaStore assign
                    code=content,
                    language=lang,
                    pattern_type="idiom",  # default; could be refined with deeper analysis
                    source_repo=f"https://github.com/{owner}/{repo}",
                    source_file=path,
                    quality_score=75.0,  # default; could be refined with deeper analysis
                    license=repo_info.get("license", {}).get("spdx_id", "unknown"),
                    description=f"Indexed from {owner}/{repo}/{path}",
                )
                patterns.append(pattern)
                indexed += 1

            except Exception as e:
                errors.append(f"Error fetching {path}: {e}")
                skipped += 1

        if patterns:
            try:
                self.store.add_patterns_batch(patterns)
            except Exception as e:
                errors.append(f"ChromaDB batch add failed: {e}")

        return IndexResult(
            repo=f"{owner}/{repo}",
            indexed_files=indexed,
            skipped_files=skipped,
            total_bytes=total_bytes,
            duration_sec=round(time.time() - start, 2),
            errors=errors,
        )

    def index_github_url(self, url: str, max_files: int = 200) -> IndexResult:
        """
        Index a GitHub URL directly (parses owner/repo from URL).
        Accepts: https://github.com/owner/repo, github.com/owner/repo
        """
        parsed = parse_github_url(url)
        if not parsed:
            return IndexResult(
                repo=url, indexed_files=0, skipped_files=0, total_bytes=0,
                duration_sec=0.0, errors=[f"Could not parse GitHub URL: {url}"],
            )
        owner, repo = parsed
        return self.index_repo(owner, repo, max_files=max_files)

    def index_multiple_repos(
        self,
        repos: list[str],
        max_files_per_repo: int = 200,
        delay_sec: float = 1.0,
    ) -> list[IndexResult]:
        """
        Index multiple repos sequentially (respects GitHub rate limits).
        repos: list of "owner/repo" strings
        """
        results = []
        for repo in repos:
            parts = repo.split("/")
            if len(parts) != 2:
                results.append(IndexResult(
                    repo=repo, indexed_files=0, skipped_files=0, total_bytes=0,
                    duration_sec=0.0, errors=[f"Invalid repo format: {repo}"],
                ))
                continue
            result = self.index_repo(parts[0], parts[1], max_files=max_files_per_repo)
            results.append(result)
            if delay_sec > 0:
                time.sleep(delay_sec)
        return results

    def get_stats(self) -> dict:
        """Return current reference DB stats."""
        return self.store.get_stats()


if __name__ == "__main__":
    indexer = RepoIndexer()
    print("=== RepoIndexer smoke test ===")

    stats = indexer.get_stats()
    print(f"  Reference DB: {stats['total_patterns']} patterns")

    # Try indexing a small well-known permissive repo
    result = indexer.index_repo("torvalds", "linux", ref="master", max_files=5)
    print(f"  Index result: {result.indexed_files} indexed, {result.skipped_files} skipped")
    if result.errors:
        print(f"  Errors: {result.errors}")