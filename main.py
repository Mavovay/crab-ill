"""Thin CLI entrypoint: loads config.toml once, applies CLI overrides, runs pipeline."""

import os
import tomllib
from typing import Any, Dict

from crab_ill.cli import parse_args
from crab_ill.pipeline import run_pipeline

def load_config(path: str) -> Dict[str, Any]:
    """Load runtime configuration from TOML, falling back to safe defaults if missing."""
    defaults: Dict[str, Any] = {
        "FILES": {
            "RULES_FILE": "search_rules.yaml",
            "OUTPUT_FILE": "output/results.jsonl",
            "DDGS_OUTPUT_FILE": "output/ddgs_raw.json",
            "URLSCAN_OUTPUT_FILE": "output/urlscan_raw.json",
            "CC_OUTPUT_FILE": "output/commoncrawl_raw.json",
        },
        "SCAN": {
            "WORKERS": 3,
            "DOMAIN_DELAY": 1.0,
            "MAX_PIVOTS_PER_SEED": 5,
            "TIMEOUT": 15,
        },
        "DDGS": {
            "MAX_RESULTS": 20,
            "MAX_PAGES": 10,
            "DELAY": 2.0,
            "REGION": "id-id",
            "SAFESEARCH": "off",
            "BACKEND": "auto",
        },
        "URLSCAN": {
            "API_URL": "https://urlscan.io/api/v1/search/",
            "SIZE": 20,
            "DELAY": 1.5,
        },
    }

    if not os.path.exists(path):
        return defaults

    with open(path, "rb") as f:
        loaded = tomllib.load(f)

    for section, values in loaded.items():
        if isinstance(values, dict) and section in defaults:
            defaults[section].update(values)
        else:
            defaults[section] = values
    return defaults


def main() -> None:
    """Parse CLI flags, load config.toml, and launch the passive pipeline."""
    args = parse_args()
    cfg = load_config(args["config_file"])

    # CLI flags override config.toml values when explicitly provided
    if args["rules_file"]:
        cfg["FILES"]["RULES_FILE"] = args["rules_file"]
    if args["output_file"]:
        cfg["FILES"]["OUTPUT_FILE"] = args["output_file"]
    if args["number_page"] is not None:
        cfg["DDGS"]["MAX_PAGES"] = args["number_page"]

    run_pipeline(
        cfg=cfg,
        mode=args["mode"],
        limit=args["limit"],
        verbose=args["verbose"],
    )


if __name__ == "__main__":
    main()
