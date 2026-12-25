"""Passive RDAP domain lookup helper using the public rdap.org bootstrap service."""

import time
from typing import Any, Dict, Optional
import requests
import config


def rdap_lookup(domain: str, retries: int = config.RDAP_RETRIES) -> Optional[Dict[str, Any]]:
    """Query rdap.org for a domain with retry backoff on HTTP 429.

    Args:
        domain: Target domain name.
        retries: Maximum number of attempts on rate-limit responses.

    Returns:
        Parsed RDAP JSON payload, or None if not found (404) or exhausted.
    """
    url = f"https://rdap.org/domain/{domain}"
    for attempt in range(retries):
        r = requests.get(url, timeout=config.REQUEST_TIMEOUT)
        if r.status_code == 200:
            return r.json()
        if r.status_code == 429:
            time.sleep(5 * (attempt + 1))
            continue
        if r.status_code == 404:
            return None
        r.raise_for_status()
    return None


def summarize(data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract key registration fields from a raw RDAP JSON response.

    Args:
        data: Raw JSON dictionary returned by rdap.org.

    Returns:
        Normalized summary dictionary with registrar, dates, nameservers, and status.
    """
    events = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in ent.get("vcardArray", [None, []])[1]:
                if item[0] == "fn":
                    registrar = item[3]
    return {
        "domain": data.get("ldhName"),
        "registrar": registrar,
        "created": events.get("registration"),
        "expires": events.get("expiration"),
        "updated": events.get("last changed"),
        "nameservers": [ns["ldhName"] for ns in data.get("nameservers", [])],
        "status": data.get("status", []),
    }


def scan_rdap(domain: str) -> Dict[str, Any]:
    """Run a safe RDAP lookup and return a JSON-serializable summary.

    Args:
        domain: Target domain name.

    Returns:
        Summarized RDAP dictionary, or an error dictionary if lookup failed.
    """
    try:
        info = rdap_lookup(domain)
        if not info:
            return {"domain": domain, "found": False}
        result = summarize(info)
        result["found"] = True
        return result
    except Exception as exc:
        return {"domain": domain, "error": str(exc)}
