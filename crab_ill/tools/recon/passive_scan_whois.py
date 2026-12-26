"""Passive WHOIS domain lookup helper with normalized JSON-safe output."""

import datetime
from typing import Any, Dict, List, Optional

import whois


def _serialize_date(value: Any) -> Optional[str]:
    """Convert a datetime/date (or list of them) to a single ISO 8601 string."""
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return str(value).strip() if value else None


def _as_sorted_list(value: Any, lowercase: bool = False) -> List[str]:
    """Normalize a string, list, or set field into a sorted unique string list."""
    if not value:
        return []
    items = value if isinstance(value, (list, set, tuple)) else [value]
    cleaned: List[str] = []
    for item in items:
        if item is None:
            continue
        text = str(item).strip().rstrip(".")
        if lowercase:
            text = text.lower()
        if text:
            cleaned.append(text)
    return sorted(set(cleaned))


def _first_str(value: Any) -> Optional[str]:
    """Extract the first non-empty string from a scalar or list WHOIS field."""
    if isinstance(value, list):
        value = next((v for v in value if v), None)
    text = str(value).strip() if value else ""
    return text or None


def scan_whois(domain: str) -> Dict[str, Any]:
    """Query WHOIS for a domain and return a consistent, normalized record.

    Args:
        domain: Target domain name.

    Returns:
        Normalized WHOIS dictionary suitable for JSONL/SQLite storage,
        or an error dictionary on failure.
    """
    try:
        info = whois.whois(domain)
        raw = dict(info) if info else {}

        return {
            "domain": domain,
            "ok": True,
            "registrar": _first_str(raw.get("registrar")),
            "org": _first_str(raw.get("org")),
            "country": _first_str(raw.get("country")),
            "created": _serialize_date(raw.get("creation_date")),
            "expires": _serialize_date(raw.get("expiration_date")),
            "updated": _serialize_date(raw.get("updated_date")),
            "nameservers": _as_sorted_list(raw.get("name_servers"), lowercase=True),
            "status": _as_sorted_list(raw.get("status")),
            "emails": _as_sorted_list(raw.get("emails"), lowercase=True),
        }
    except Exception as exc:
        return {
            "domain": domain,
            "ok": False,
            "error": str(exc),
        }
