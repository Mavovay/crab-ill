"""Passive public DNS record enumerator over DNS-over-HTTPS (A, AAAA, NS, MX, TXT, CNAME)."""

from typing import Any, Dict, List

import httpx

DOH_URL = "https://cloudflare-dns.com/dns-query"
RECORD_TYPES: Dict[str, int] = {
    "A": 1,
    "AAAA": 28,
    "NS": 2,
    "MX": 15,
    "TXT": 16,
    "CNAME": 5,
}


def _query_doh(
    client: httpx.Client,
    domain: str,
    rtype: str,
    expected_type: int,
) -> List[str]:
    """Query Cloudflare DNS-over-HTTPS JSON API for a single record type.

    Args:
        client: Reusable httpx.Client session.
        domain: Target domain name.
        rtype: DNS record type name (e.g., 'A', 'NS', 'TXT').
        expected_type: Numeric DNS type code used to filter Answer records.

    Returns:
        Sorted list of matching record strings, or an empty list if unavailable.
    """
    try:
        resp = client.get(
            DOH_URL,
            params={"name": domain, "type": rtype},
            headers={"accept": "application/dns-json"},
        )
        resp.raise_for_status()
        data = resp.json()

        return sorted({
            ans["data"].strip().strip('"').rstrip(".")
            for ans in data.get("Answer", [])
            if ans.get("type") == expected_type and ans.get("data")
        })
    except (httpx.HTTPError, ValueError):
        return []


def scan_dnsx(
    domain: str,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Enumerate public DNS records for a single domain over DoH.

    Args:
        domain: Root domain name to query.
        timeout: Per-request HTTP timeout in seconds.

    Returns:
        Normalized dictionary with active flag, flattened IP list, and records.
    """
    try:
        with httpx.Client(timeout=timeout) as client:
            records = {
                rtype: _query_doh(client, domain, rtype, type_code)
                for rtype, type_code in RECORD_TYPES.items()
            }

        # Flat IP list ready for downstream enrichment (e.g., Shodan InternetDB)
        ips = sorted(set(records["A"] + records["AAAA"]))
        is_active = bool(ips or records["CNAME"])

        return {
            "domain": domain,
            "ok": True,
            "active": is_active,
            "ips": ips,
            "records": records,
        }
    except Exception as exc:
        return {
            "domain": domain,
            "ok": False,
            "active": False,
            "ips": [],
            "records": {rtype: [] for rtype in RECORD_TYPES},
            "error": str(exc),
        }
