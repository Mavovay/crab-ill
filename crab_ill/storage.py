"""JSON load/save helpers for scan outputs."""

from __future__ import annotations

import json
import os
from typing import Any


def load_json(path: str, default: Any) -> Any:
    """Load JSON from disk, returning ``default`` if missing or invalid."""
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, type(default)) else default
    except (json.JSONDecodeError, OSError):
        return default


def save_json(path: str, data: Any) -> None:
    """Write JSON data to disk using UTF-8, creating parent directories if needed."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
