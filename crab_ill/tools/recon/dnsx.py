"""Passive public DNS record enumerator (A, AAAA, NS, MX, TXT, CNAME)."""

from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver

RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CNAME")


def _query_record(resolver: dns.resolver.Resolver, domain: str, rtype: str) -> List[str]:
    """Query a single DNS record type and return normalized unique values.

    Args:
        resolver: Configured dnspython Resolver instance.
        domain: Target domain name.
        rtype: DNS record type to query.

    Returns:
        Sorted list of record strings, or an empty list if unavailable.
    """
    try:
        answers = resolver.resolve(domain, rtype)
        values: List[str] = []
        for rdata in answers:
            text = rdata.to_text().strip().strip('"').rstrip(".")
            if text:
                values.append(text)
        return sorted(set(values))
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.resolver.LifetimeTimeout,
    ):
        return []


def scan_dnsx(
    domain: str,
    timeout: float = 5.0,
    resolvers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Enumerate public DNS records for a single domain.

    Args:
        domain: Root domain name to query.
        timeout: Per-query DNS timeout in seconds.
        resolvers: Optional list of custom DNS resolver IPs.

    Returns:
        Normalized dictionary with active flag, flattened IP list, and records.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    if resolvers:
        resolver.nameservers = resolvers

    try:
        records = {rtype: _query_record(resolver, domain, rtype) for rtype in RECORD_TYPES}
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
