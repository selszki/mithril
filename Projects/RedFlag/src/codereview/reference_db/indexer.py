#!/usr/bin/env python3
"""
RedFlag Reference DB Indexer
Loads curated seed patterns into ChromaDB.
"""
import os, json, glob
from pathlib import Path
from typing import Optional
from dataclasses import asdict

from .chroma_store import ChromaStore, ReferencePattern
from logging_config import get_logger
log = get_logger("codereview.indexer")


SEED_DIR = os.path.join(os.path.dirname(__file__), "seed")

# Languages with seed data currently indexed.
# security/ is a topic directory — its patterns carry actual language fields (e.g. python).
# To meet the 10-language minimum, add curated patterns to these directories:
#   seed/go/          → go.json (or Go-specific subdirectory)
#   seed/rust/        → rust.json
# All other languages listed below currently have seed data.
SUPPORTED_LANGUAGES = {
    "python", "typescript", "go", "rust",
    # future expansion: "java", "cpp", "ruby", "php", "swift", "kotlin"
}


def load_seed_patterns(seed_dir: Optional[str] = None) -> list[ReferencePattern]:
    """
    Load all .json seed files from the seed directory.
    Each file contains a list of pattern objects.
    """
    seed_dir = seed_dir or SEED_DIR
    patterns = []

    for json_path in glob.glob(os.path.join(seed_dir, "**/*.json"), recursive=True):
        with open(json_path, "r") as f:
            try:
                items = json.load(f)
                if isinstance(items, list):
                    for item in items:
                        patterns.append(ReferencePattern(
                            id=item.get("id", ""),
                            code=item["code"],
                            language=item["language"],
                            pattern_type=item["pattern_type"],
                            source_repo=item.get("source_repo", "mithril-curated"),
                            source_file=item.get("source_file", json_path),
                            quality_score=item.get("quality_score", 80),
                            license=item.get("license", "MIT"),
                            description=item.get("description", ""),
                        ))
            except (json.JSONDecodeError, KeyError) as e:
                print(f"  [WARN] Skipping {json_path}: {e}")

    return patterns


def build_index(seed_dir: Optional[str] = None, reset: bool = False) -> dict:
    """
    Load seed patterns and index them into ChromaDB.
    Returns indexing statistics.
    """
    store = ChromaStore()

    if reset:
        print("  Resetting existing collection...")
        store.reset()

    patterns = load_seed_patterns(seed_dir)
    print(f"  Loaded {len(patterns)} seed patterns")

    if not patterns:
        return {"status": "no_patterns", "loaded": 0}

    # Batch insert
    ids = store.add_patterns_batch(patterns)
    print(f"  Indexed {len(ids)} patterns")

    stats = store.get_stats()
    return {
        "status": "indexed",
        "loaded": len(patterns),
        "indexed": len(ids),
        "stats": stats,
    }


if __name__ == "__main__":
    result = build_index()
    print(f"\n=== Index Build Result ===")
    print(f"  Status: {result['status']}")
    print(f"  Loaded: {result.get('loaded', 0)}")
    print(f"  Indexed: {result.get('indexed', 0)}")
    stats = result.get("stats", {})
    print(f"  Total in DB: {stats.get('total_patterns', 0)}")
    print(f"  By language: {stats.get('by_language', {})}")
    print(f"  By type: {stats.get('by_pattern_type', {})}")
