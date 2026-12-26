"""Passive WHOIS domain lookup helper with JSON-safe serialization."""

import datetime
from typing import Any, Dict
import whois
import config


def _serialize(value: Any) -> Any:
    """Recursively convert datetime, date, and set values into JSON-safe types.

    Args:
        value: Arbitrary value returned by python-whois.

    Returns:
        JSON-serializable representation of the input value.
    """
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    if isinstance(value, list):
        return [_serialize(v) for v in value]
    if isinstance(value, set):
        return sorted(_serialize(v) for v in value)
    if isinstance(value, dict):
        return {k: _serialize(v) for k, v in value.items()}
    return value


def scan_whois(domain: str) -> Dict[str, Any]:
    """Query WHOIS for a domain and return JSON-serializable fields.

    Args:
        domain: Target domain name.

    Returns:
        Dictionary of WHOIS fields, or an error dictionary on failure.
    """
    try:
        domain_info = whois.whois(domain)
        return {k: _serialize(v) for k, v in dict(domain_info).items() if v is not None}
    except Exception as exc:
        return {"domain": domain, "error": str(exc)}
