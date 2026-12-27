"""Passive IP-to-ASN lookup using Team Cymru over DoH with RIPEstat fallback."""

import ipaddress
from typing import Any, Dict, Iterable, List, Optional

import httpx

DOH_URL = "https://cloudflare-dns.com/dns-query"
RIPESTAT_URL = "https://stat.ripe.net/data/network-info/data.json"
TXT_TYPE = 16


def _query_txt(client: httpx.Client, qname: str) -> Optional[str]:
    """Return the first TXT record string for qname via Cloudflare DoH, or None."""
    try:
        resp = client.get(
            DOH_URL,
            params={"name": qname, "type": "TXT"},
            headers={"accept": "application/dns-json"},
        )
        resp.raise_for_status()
        for ans in resp.json().get("Answer", []):
            if ans.get("type") == TXT_TYPE and ans.get("data"):
                return ans["data"].strip().strip('"')
    except (httpx.HTTPError, ValueError):
        return None
    return None


def _lookup_as_name(client: httpx.Client, asn: str) -> Optional[str]:
    """Look up the organization name for an ASN via AS<num>.asn.cymru.com."""
    raw = _query_txt(client, f"AS{asn}.asn.cymru.com")
    if not raw:
        return None
    parts = [p.strip() for p in raw.split("|")]
    return parts[4] if len(parts) >= 5 else None


def _lookup_ripestat(ip: str, client: httpx.Client) -> Dict[str, Any]:
    """Fallback ASN and BGP prefix lookup using the free RIPEstat Data API."""
    try:
        resp = client.get(RIPESTAT_URL, params={"resource": ip})
        resp.raise_for_status()
        data = resp.json().get("data", {})
        asns = data.get("asns") or []
        asn = str(asns[0]) if asns else None
        prefix = data.get("prefix")
        if not asn:
            return {"ip": ip, "ok": True, "found": False, "source": "ripestat"}
        as_name = _lookup_as_name(client, asn)
        return {
            "ip": ip,
            "ok": True,
            "found": True,
            "source": "ripestat",
            "asn": asn,
            "prefix": prefix,
            "country": None,
            "registry": None,
            "as_name": as_name,
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"ip": ip, "ok": False, "found": False, "source": "ripestat", "error": str(exc)}


def lookup_ip_asn(ip: str, client: httpx.Client) -> Dict[str, Any]:
    """Resolve ASN, prefix, country, and org name for a single IP address.

    Uses Team Cymru over DoH for IPv4 and falls back to RIPEstat for IPv6
    or when Team Cymru has no answer.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "ok": False, "found": False, "error": "invalid ip"}

    if addr.version == 4:
        reversed_ip = ".".join(reversed(ip.split(".")))
        raw = _query_txt(client, f"{reversed_ip}.origin.asn.cymru.com")
        if raw:
            # Format: "ASN | BGP Prefix | CC | Registry | Allocated"
            parts = [p.strip() for p in raw.split("|")]
            asn = parts[0].split()[0] if parts and parts[0] else None
            prefix = parts[1] if len(parts) >= 2 else None
            country = parts[2] if len(parts) >= 3 else None
            registry = parts[3] if len(parts) >= 4 else None
            as_name = _lookup_as_name(client, asn) if asn else None
            return {
                "ip": ip,
                "ok": True,
                "found": True,
                "source": "cymru_doh",
                "asn": asn,
                "prefix": prefix,
                "country": country,
                "registry": registry,
                "as_name": as_name,
            }

    return _lookup_ripestat(ip, client)


def scan_asn_from_ips(ips: Iterable[str], timeout: float = 5.0) -> List[Dict[str, Any]]:
    """Run passive ASN lookups for a list of unique IP addresses."""
    unique_ips = sorted({ip.strip() for ip in ips if ip and ip.strip()})
    if not unique_ips:
        return []

    with httpx.Client(timeout=timeout) as client:
        return [lookup_ip_asn(ip, client) for ip in unique_ips]
