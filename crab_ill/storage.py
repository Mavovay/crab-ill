"""Append-only JSONL storage helpers for crash-safe scan persistence."""

import json
import os
from typing import Any, Dict, Iterable, Iterator, Set


def append_jsonl(path: str, record: Dict[str, Any]) -> None:
    """Append a single JSON object as one line in a JSONL file.

    Args:
        path: Destination .jsonl file path.
        record: JSON-serializable scan record dictionary.
    """
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def iter_jsonl(path: str) -> Iterator[Dict[str, Any]]:
    """Yield parsed JSON records from a JSONL file, skipping malformed lines."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    yield item
            except json.JSONDecodeError:
                continue


def load_seen_domains(path: str) -> Set[str]:
    """Return the set of domain names already recorded in a JSONL file."""
    return {
        item["domain"]
        for item in iter_jsonl(path)
        if item.get("domain")
    }
