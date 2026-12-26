"""Passive Shodan InternetDB lookup client for open ports and known CVEs."""

import time
from typing import Any, Dict, Iterable, List, Optional

import requests

INTERNETDB_URL = "https://internetdb.shodan.io"


def scan_internetdb_ip(
    ip: str,
    timeout: int = 10,
    session: Optional[requests.Session] = None,
) -> Dict[str, Any]:
    """Query Shodan InternetDB for a single IP address.

    Args:
        ip: IPv4 or IPv6 address resolved from DNS/dnsx.
        timeout: Request timeout in seconds.
        session: Optional reusable requests.Session for connection pooling.

    Returns:
        Dictionary containing ports, hostnames, cpes, tags, and vulns,
        or an error/empty marker if unavailable.
    """
    client = session or requests
    url = f"{INTERNETDB_URL}/{ip}"

    try:
        r = client.get(url, timeout=timeout)

        # InternetDB returns 404 when Shodan has no records for an IP
        if r.status_code == 404:
            return {
                "ip": ip,
                "found": False,
                "ports": [],
                "hostnames": [],
                "cpes": [],
                "tags": [],
                "vulns": [],
            }

        r.raise_for_status()
        payload = r.json()

        return {
            "ip": payload.get("ip", ip),
            "found": True,
            "ports": payload.get("ports", []),
            "hostnames": payload.get("hostnames", []),
            "cpes": payload.get("cpes", []),
            "tags": payload.get("tags", []),
            "vulns": payload.get("vulns", []),
        }
    except (requests.RequestException, ValueError) as exc:
        return {"ip": ip, "found": False, "error": str(exc)}


def scan_internetdb_ips(
    ips: Iterable[str],
    delay: float = 0.5,
    timeout: int = 10,
) -> List[Dict[str, Any]]:
    """Query Shodan InternetDB for multiple unique IPs with a shared session.

    Args:
        ips: Iterable of IP addresses from dnsx output.
        delay: Seconds to pause between consecutive lookups.
        timeout: Request timeout per IP in seconds.

    Returns:
        List of InternetDB lookup results, one per unique IP.
    """
    unique_ips = sorted({ip.strip() for ip in ips if ip and ip.strip()})
    results: List[Dict[str, Any]] = []

    with requests.Session() as session:
        for idx, ip in enumerate(unique_ips):
            results.append(scan_internetdb_ip(ip, timeout=timeout, session=session))
            if idx < len(unique_ips) - 1 and delay > 0:
                time.sleep(delay)

    return results
