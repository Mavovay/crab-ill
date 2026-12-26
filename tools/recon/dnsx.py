"""Passive public DNS record enumerator (A, AAAA, NS, MX, TXT, CNAME)."""

import json
import os
import time
from typing import Any, Dict, Iterable, List

import dns.exception
import dns.resolver

import config


def load_existing_dnsx(path: str) -> Dict[str, Any]:
    """Load previously saved DNS enumeration results from JSON.

    Args:
        path: Path to the dnsx JSON output file.

    Returns:
        Dictionary keyed by domain, or an empty dict if unavailable.
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _query_record(resolver: dns.resolver.Resolver, domain: str, rtype: str) -> List[str]:
    """Query a single DNS record type and return normalized string values.

    Args:
        resolver: Configured dnspython Resolver instance.
        domain: Target domain name.
        rtype: DNS record type ('A', 'AAAA', 'NS', 'MX', 'TXT', 'CNAME').

    Returns:
        Sorted list of record strings, or an empty list if none found.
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


def scan_dnsx(domain: str, timeout: float = config.DNSX_TIMEOUT) -> Dict[str, Any]:
    """Enumerate public DNS records for a single domain.

    Args:
        domain: Root domain name to query.
        timeout: Per-query DNS timeout in seconds.

    Returns:
        Dictionary containing A, AAAA, NS, MX, TXT, CNAME records and active status.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    # Use public DoH-friendly resolvers if configured in config.py
    if getattr(config, "DNSX_RESOLVERS", None):
        resolver.nameservers = config.DNSX_RESOLVERS

    records: Dict[str, List[str]] = {}
    for rtype in ("A", "AAAA", "NS", "MX", "TXT", "CNAME"):
        records[rtype] = _query_record(resolver, domain, rtype)

    is_active = bool(records["A"] or records["AAAA"] or records["CNAME"])
    return {
        "domain": domain,
        "active": is_active,
        "records": records,
    }


def run_dnsx(
    domains: Iterable[str],
    output_file: str = config.DNSX_OUTPUT_FILE,
    delay: float = config.DNSX_DELAY,
) -> Dict[str, Any]:
    """Run DNS enumeration across multiple domains and save results to JSON.

    Args:
        domains: Iterable of domain names to resolve.
        output_file: Destination JSON path inside the output directory.
        delay: Seconds to pause between consecutive domains.

    Returns:
        Merged dictionary of DNS results keyed by domain.
    """
    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
    results = load_existing_dnsx(output_file)
    new_count = 0

    for domain in domains:
        if domain in results:
            continue
        print(f"[DNSX] Resolving {domain}...")
        results[domain] = scan_dnsx(domain)
        new_count += 1
        if delay > 0:
            time.sleep(delay)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"[DNSX] Saved {len(results)} domains to {output_file} ({new_count} new)")
    return results