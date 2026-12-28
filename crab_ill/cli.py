"""Command-line argument parser for crab-ill using getopt."""

import getopt
import sys
from typing import Any, Dict

USAGE = (
    "Usage: python main.py "
    "[-p|--passive-scan] [-n|--number-page N] [-l|--limit N] "
    "[-r|--rules PATH] [-c|--config PATH] [-o|--output PATH] "
    "[-v|--verbose] [-h|--help]"
)


def parse_args(argv: list[str] | None = None) -> Dict[str, Any]:
    """Parse CLI flags and return an override dictionary.

    Args:
        argv: Optional argument list (defaults to sys.argv[1:]).

    Returns:
        Dictionary of parsed CLI options with defaults applied.
    """
    raw_args = sys.argv[1:] if argv is None else argv
    options: Dict[str, Any] = {
        "mode": "passive",
        "number_page": None,
        "limit": None,
        "rules_file": None,
        "config_file": "config.toml",
        "output_file": None,
        "verbose": False,
    }

    try:
        opts, _ = getopt.getopt(
            raw_args,
            "hpn:l:r:c:o:v",
            [
                "help",
                "passive-scan",
                "number-page=",
                "limit=",
                "rules=",
                "config=",
                "output=",
                "verbose",
            ],
        )
    except getopt.GetoptError as exc:
        print(f"Error: {exc}\n{USAGE}", file=sys.stderr)
        sys.exit(2)

    for opt, val in opts:
        if opt in ("-h", "--help"):
            print(USAGE)
            sys.exit(0)
        elif opt in ("-p", "--passive-scan"):
            options["mode"] = "passive"
        elif opt in ("-n", "--number-page"):
            options["number_page"] = _parse_positive_int(opt, val)
        elif opt in ("-l", "--limit"):
            options["limit"] = _parse_positive_int(opt, val)
        elif opt in ("-r", "--rules"):
            options["rules_file"] = val
        elif opt in ("-c", "--config"):
            options["config_file"] = val
        elif opt in ("-o", "--output"):
            options["output_file"] = val
        elif opt in ("-v", "--verbose"):
            options["verbose"] = True

    return options


def _parse_positive_int(flag: str, value: str) -> int:
    """Convert a numeric flag value to a positive integer or exit cleanly."""
    try:
        parsed = int(value)
        if parsed < 1:
            raise ValueError("must be >= 1")
        return parsed
    except ValueError:
        print(f"Error: {flag} expects a positive integer, got {value!r}\n{USAGE}", file=sys.stderr)
        sys.exit(2)
