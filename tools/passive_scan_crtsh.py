"""Passive Certificate Transparency lookup helper using pycrtsh."""

import time
from typing import Any, Dict, List
from pycrtsh import Crtsh, PycrtshException
import config

_client = Crtsh()


def search_with_retry(domain: str, retries: int = config.CRTSH_RETRIES, delay: int = config.CRTSH_RETRY_DELAY) -> List[Dict[str, Any]]:
    """Query crt.sh for certificates with linear backoff on transient HTTP errors.

    Args:
        domain: Target domain name.
        retries: Maximum retry attempts on 429/502/503 responses.
        delay: Base delay in seconds multiplied by attempt number.

    Returns:
        List of certificate dictionaries returned by pycrtsh.

    Raises:
        RuntimeError: If crt.sh continues refusing requests after all retries.
    """
    for attempt in range(retries):
        try:
            return _client.search(domain)
        except PycrtshException as e:
            if "429" in str(e) or "502" in str(e) or "503" in str(e):
                wait = delay * (attempt + 1)
                print(f"[CRTSH] Rate limited on {domain}, retrying in {wait}s...")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError("crt.sh still refusing after retries")


def scan_crtsh(domain: str) -> Dict[str, Any]:
    """Retrieve and deduplicate certificate SAN/CN hostnames for a domain.

    Args:
        domain: Target domain name.

    Returns:
        Dictionary with cert_count and sorted unique hostnames, or an error message.
    """
    try:
        certs = search_with_retry(domain)
        names = sorted({
            cert.get("name", "").strip().lower()
            for cert in certs
            if cert.get("name")
        })
        return {
            "domain": domain,
            "cert_count": len(certs),
            "names": names,
        }
    except Exception as exc:
        return {"domain": domain, "error": str(exc)}
