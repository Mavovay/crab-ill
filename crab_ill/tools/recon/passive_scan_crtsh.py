"""Passive Certificate Transparency lookup helper using pycrtsh."""

import time
from typing import Any, Dict, List, Set

from pycrtsh import Crtsh, PycrtshException


def _search_with_retry(
    domain: str,
    retries: int = 3,
    retry_delay: float = 3.0,
) -> List[Dict[str, Any]]:
    """Query crt.sh for certificates with linear backoff on transient errors.

    Args:
        domain: Target domain name.
        retries: Maximum retry attempts on 429/502/503 responses.
        retry_delay: Base delay in seconds multiplied by attempt number.

    Returns:
        List of certificate dictionaries returned by pycrtsh.

    Raises:
        RuntimeError: If crt.sh refuses requests after all retry attempts.
    """
    # Instantiate per call to avoid sharing mutable client state across threads
    client = Crtsh()

    for attempt in range(retries):
        try:
            return client.search(domain) or []
        except PycrtshException as exc:
            msg = str(exc)
            if any(code in msg for code in ("429", "502", "503")):
                if attempt < retries - 1:
                    time.sleep(retry_delay * (attempt + 1))
                    continue
            raise
    raise RuntimeError("crt.sh refused requests after retries")


def scan_crtsh(
    domain: str,
    retries: int = 3,
    retry_delay: float = 3.0,
) -> Dict[str, Any]:
    """Retrieve and deduplicate certificate SAN/CN hostnames for a domain.

    Args:
        domain: Target domain name.
        retries: Maximum retry attempts on transient HTTP errors.
        retry_delay: Base backoff delay in seconds.

    Returns:
        Normalized dictionary with cert count and sorted unique hostnames.
    """
    try:
        certs = _search_with_retry(domain, retries=retries, retry_delay=retry_delay)
        unique_names: Set[str] = set()

        for cert in certs:
            raw_name = cert.get("name") or ""
            # crt.sh frequently packs multiple SAN entries separated by newlines
            for line in raw_name.splitlines():
                cleaned = line.strip().lower()
                if cleaned:
                    unique_names.add(cleaned)

        return {
            "domain": domain,
            "ok": True,
            "cert_count": len(certs),
            "names": sorted(unique_names),
        }
    except Exception as exc:
        return {
            "domain": domain,
            "ok": False,
            "cert_count": 0,
            "names": [],
            "error": str(exc),
        }
