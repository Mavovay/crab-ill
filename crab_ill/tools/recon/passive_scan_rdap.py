"""Passive RDAP domain lookup helper using the public rdap.org bootstrap service."""

import time
from typing import Any, Dict, List, Optional

import requests

RDAP_BASE_URL = "https://rdap.org/domain"


def _rdap_lookup(
    domain: str,
    timeout: int = 15,
    retries: int = 3,
) -> Optional[Dict[str, Any]]:
    """Query rdap.org for a domain with retry backoff on HTTP 429.

    Args:
        domain: Target domain name.
        timeout: Request timeout in seconds.
        retries: Maximum number of attempts on rate-limit responses.

    Returns:
        Parsed RDAP JSON payload, or None if not found (404).
    """
    url = f"{RDAP_BASE_URL}/{domain}"
    for attempt in range(retries):
        r = requests.get(url, timeout=timeout)
        if r.status_code == 200:
            return r.json()
        if r.status_code == 429:
            if attempt < retries - 1:
                time.sleep(5 * (attempt + 1))
                continue
            raise RuntimeError("rdap.org rate limit exceeded after retries")
        if r.status_code == 404:
            return None
        r.raise_for_status()
    return None


def _summarize(domain: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized registration fields from a raw RDAP payload.

    Args:
        domain: Queried domain name.
        data: Raw JSON dictionary returned by rdap.org.

    Returns:
        Normalized RDAP record dictionary.
    """
    events: Dict[str, str] = {}
    for event in data.get("events", []):
        action = event.get("eventAction")
        date = event.get("eventDate")
        if action and date:
            events[action] = date

    registrar: Optional[str] = None
    for ent in data.get("entities", []):
        if "registrar" not in ent.get("roles", []):
            continue
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    registrar = str(item[3]).strip()
                    break
        if registrar:
            break

    nameservers: List[str] = sorted({
        ns["ldhName"].strip().lower().rstrip(".")
        for ns in data.get("nameservers", [])
        if isinstance(ns, dict) and ns.get("ldhName")
    })

    return {
        "domain": (data.get("ldhName") or domain).lower(),
        "ok": True,
        "found": True,
        "registrar": registrar,
        "created": events.get("registration"),
        "expires": events.get("expiration"),
        "updated": events.get("last changed"),
        "nameservers": nameservers,
        "status": sorted(set(data.get("status", []))),
    }


def scan_rdap(
    domain: str,
    timeout: int = 15,
    retries: int = 3,
) -> Dict[str, Any]:
    """Run a safe RDAP lookup and return a normalized JSON-serializable record.

    Args:
        domain: Target domain name.
        timeout: Request timeout in seconds.
        retries: Maximum retry attempts on HTTP 429.

    Returns:
        Normalized RDAP dictionary, or an error dictionary if lookup failed.
    """
    try:
        info = _rdap_lookup(domain, timeout=timeout, retries=retries)
        if not info:
            return {
                "domain": domain,
                "ok": True,
                "found": False,
                "registrar": None,
                "created": None,
                "expires": None,
                "updated": None,
                "nameservers": [],
                "status": [],
            }
        return _summarize(domain, info)
    except Exception as exc:
        return {
            "domain": domain,
            "ok": False,
            "found": False,
            "error": str(exc),
        }
