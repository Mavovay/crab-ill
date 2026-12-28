"""Domain normalization, Indonesian ccTLD handling, exclusion checks, and URL defanging."""

from typing import Iterable
from urllib.parse import urlparse

# Two-part Indonesian second-level domains to preserve when extracting root domains
ID_SLDS = {
    "co",
    "my",
    "ac",
    "or",
    "go",
    "web",
    "sch",
    "net",
    "biz",
    "desa",
    "mil",
    "ponpes",
}


def extract_hostname(url_or_host: str) -> str:
    """Extract a lowercase hostname without port, wildcard prefix, or leading 'www.'.

    Args:
        url_or_host: Raw URL, hostname, optional port, or wildcard SAN entry.

    Returns:
        Normalized hostname string, or empty string if invalid.
    """
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    host = parsed.netloc or parsed.path.split("/", 1)[0]
    host = host.strip().lower().removeprefix("*.").split(":", 1)[0]
    return host.removeprefix("www.").rstrip(".")


def extract_root_domain(url_or_host: str) -> str:
    """Normalize a URL or hostname down to its registrable root domain.

    Args:
        url_or_host: Raw URL, hostname, optional port, or wildcard SAN entry.

    Returns:
        Registrable root domain string, or empty string if invalid.
    """
    host = extract_hostname(url_or_host)
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and parts[-1] == "id" and parts[-2] in ID_SLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_excluded_domain(domain: str, exclude_domains: Iterable[str]) -> bool:
    """Check whether a domain matches or is a subdomain of an excluded domain.

    Args:
        domain: Target domain name.
        exclude_domains: Collection of excluded root domains.

    Returns:
        True if the domain should be skipped, False otherwise.
    """
    target = extract_hostname(domain)
    if not target:
        return True
    for excl in exclude_domains:
        cleaned = extract_hostname(excl)
        if cleaned and (target == cleaned or target.endswith("." + cleaned)):
            return True
    return False


def defang_url(url: str) -> str:
    """Defang a URL so it can be shared safely in logs, CSVs, or reports.

    Example: 'https://example.com/path' -> 'hxxps://example[.]com/path'
    """
    if not url:
        return ""
    return (
        url.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )
