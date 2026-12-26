"""Backward-compatible root entry point for crab-ill."""

from __future__ import annotations

import sys
from pathlib import Path

from crab_ill.config import load_config
from crab_ill.pipeline import run_pipeline

# Allow running `python main.py` directly without installing the package
SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def main() -> None:
    cfg = load_config(Path(__file__).resolve().parent / "config.toml")
    run_pipeline(cfg)


if __name__ == "__main__":
    main()
