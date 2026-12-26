"""Passive Common Crawl CDX index client for domain and keyword discovery."""

from __future__ import annotations

import json
import os
import time
from typing import Any, Iterable
from urllib.parse import urlparse

import requests

from .ddgs_crawl import is_excluded_domain, load_rules

DEFAULT_COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"
DEFAULT_FALLBACK_CDX_API = "https://index.commoncrawl.org/CC-MAIN-2026-44-index"
DEFAULT_HEADERS: dict[str, str] = {"User-Agent": "crab-ill/1.0"}


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------


def _extract_host(url: str) -> str:
    """Extract lowercase hostname without port or leading ``www.`` prefix.

    Args:
        url: Full URL string from a CDX record.

    Returns:
        Normalized hostname string, or an empty string if invalid.
    """
    host = urlparse(url).netloc.split(":")[0].strip().lower()
    # str.removeprefix returns a new string; return it directly
    return host.removeprefix("www.")


def _normalize_headers(
    web_header: dict[str, str] | str | None,
) -> dict[str, str]:
    """Convert a header dict or User-Agent string into a requests headers dict."""
    if isinstance(web_header, dict):
        return web_header
    if isinstance(web_header, str) and web_header.strip():
        return {"User-Agent": web_header.strip()}
    return DEFAULT_HEADERS


def load_existing(path: str) -> dict[str, Any]:
    """Load existing Common Crawl results from disk if present.

    Args:
        path: Path to the JSON results file.

    Returns:
        Dictionary of previously saved results, or an empty dict if missing
        or unreadable.
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _save_results(path: str, results: dict[str, Any]) -> None:
    """Write Common Crawl results to disk, creating parent folders if needed."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Common Crawl CDX API client
# ---------------------------------------------------------------------------


def get_latest_cdx_api(
    web_url: str = DEFAULT_COLLINFO_URL,
    web_header: dict[str, str] | str | None = None,
    fallback_api: str = DEFAULT_FALLBACK_CDX_API,
) -> str:
    """Fetch the latest Common Crawl CDX index endpoint from ``collinfo.json``.

    Args:
        web_url: URL to Common Crawl's ``collinfo.json`` metadata feed.
        web_header: Optional request headers dict or User-Agent string.
        fallback_api: Fallback CDX endpoint returned if the fetch fails.

    Returns:
        URL string of the newest available CDX API endpoint.
    """
    headers = _normalize_headers(web_header)
    try:
        r = requests.get(url=web_url, headers=headers, timeout=15)
        r.raise_for_status()
        indexes = r.json()
        if isinstance(indexes, list) and indexes and "cdx-api" in indexes[0]:
            return indexes[0]["cdx-api"]
    except (requests.RequestException, ValueError, KeyError, TypeError):
        pass
    return fallback_api


def query_common_crawl(
    pattern: str,
    cdx_api: str,
    limit: int = 100,
    retries: int = 3,
    headers: dict[str, str] | str | None = None,
) -> dict[str, Any]:
    """Query the Common Crawl CDX API for a URL or wildcard domain pattern.

    Args:
        pattern: CDX URL match pattern (e.g., ``'*gacor*'`` or ``'*.example.com/*'``).
        cdx_api: Base URL of the Common Crawl CDX endpoint.
        limit: Maximum number of CDX records to return.
        retries: Number of retry attempts on HTTP 429/503 or network errors.
        headers: Optional request headers dict or User-Agent string.

    Returns:
        Dictionary containing matched records, count, and sorted domains.
        On unrecoverable errors, includes an ``"error"`` key.
    """
    params = {"url": pattern, "output": "json", "limit": limit}
    req_headers = _normalize_headers(headers)

    for attempt in range(retries):
        try:
            r = requests.get(cdx_api, params=params, headers=req_headers, timeout=20)

            # 404 simply means no captures matched the pattern
            if r.status_code == 404:
                return {"pattern": pattern, "count": 0, "domains": [], "records": []}

            if r.status_code in (429, 503):
                wait = 4 * (attempt + 1)
                print(f"[CC] Rate limited on {pattern}, waiting {wait}s...")
                time.sleep(wait)
                continue

            r.raise_for_status()

            records: list[dict[str, Any]] = []
            domains: set[str] = set()

            # CDX JSON responses are newline-delimited (NDJSON)
            for raw_line in r.text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                url = entry.get("url", "")
                host = _extract_host(url)
                if host:
                    domains.add(host)

                records.append(
                    {
                        "url": url,
                        "status": entry.get("status"),
                        "mime": entry.get("mime"),
                        "timestamp": entry.get("timestamp"),
                        "redirect": entry.get("redirect", ""),
                    }
                )

            return {
                "pattern": pattern,
                "count": len(records),
                "domains": sorted(domains),
                "records": records,
            }

        except requests.RequestException as exc:
            if attempt == retries - 1:
                return {"pattern": pattern, "domains": [], "error": str(exc)}
            time.sleep(2)

    return {"pattern": pattern, "domains": [], "error": "max retries exceeded"}


def discover_common_crawl_from_rules(
    rules_file: str,
    output_file: str,
    limit: int = 100,
    delay: float = 1.5,
    *,
    retries: int = 3,
    collinfo_url: str = DEFAULT_COLLINFO_URL,
    headers: dict[str, str] | str | None = None,
) -> list[str]:
    """Discover candidate domains from Common Crawl using query tokens in YAML rules.

    Args:
        rules_file: Path to the YAML rules file.
        output_file: Destination JSON path for cached results.
        limit: Maximum CDX records per keyword pattern.
        delay: Seconds to pause between consecutive API calls.
        retries: Retry attempts per CDX query on transient errors.
        collinfo_url: URL to Common Crawl's ``collinfo.json`` feed.
        headers: Optional request headers dict or User-Agent string.

    Returns:
        Sorted list of unique non-excluded domains discovered via Common Crawl.
    """
    results = load_existing(output_file)
    rules = load_rules(rules_file)
    cdx_api = get_latest_cdx_api(web_url=collinfo_url, web_header=headers)

    all_excluded: list[str] = []
    keywords: list[str] = []
    seen_keywords: set[str] = set()

    for cfg in rules.values():
        all_excluded.extend(cfg.get("exclude_domains", []))
        for q in cfg.get("queries", []):
            # Use clean single tokens (len >= 4) for CDX wildcard matching
            for tok in q.lower().split():
                if ":" in tok or tok.startswith("-") or tok.isdigit() or len(tok) < 4:
                    continue
                if tok not in seen_keywords:
                    seen_keywords.add(tok)
                    keywords.append(tok)

    discovered: set[str] = set()
    for kw in keywords:
        key = f"keyword:{kw}"
        if key not in results:
            print(f"[CC] Discovering domains matching *{kw}*...")
            results[key] = query_common_crawl(
                f"*{kw}*",
                cdx_api=cdx_api,
                limit=limit,
                retries=retries,
                headers=headers,
            )
            time.sleep(delay)

        for dom in results[key].get("domains", []):
            if dom and not is_excluded_domain(dom, all_excluded):
                discovered.add(dom)

    _save_results(output_file, results)
    print(f"[CC] Saved {len(results)} entries to {output_file} ({len(discovered)} domains)")
    return sorted(discovered)


def run_common_crawl(
    domains: Iterable[str],
    output_file: str,
    limit: int = 100,
    delay: float = 1.5,
    *,
    retries: int = 3,
    collinfo_url: str = DEFAULT_COLLINFO_URL,
    headers: dict[str, str] | str | None = None,
) -> dict[str, Any]:
    """Query Common Crawl CDX records for a list of known domains.

    Args:
        domains: Iterable of domain names to look up.
        output_file: Destination JSON path for cached results.
        limit: Maximum CDX records per domain.
        delay: Seconds to pause between consecutive API calls.
        retries: Retry attempts per CDX query on transient errors.
        collinfo_url: URL to Common Crawl's ``collinfo.json`` feed.
        headers: Optional request headers dict or User-Agent string.

    Returns:
        Merged dictionary of Common Crawl records keyed by domain.
    """
    results = load_existing(output_file)
    cdx_api = get_latest_cdx_api(web_url=collinfo_url, web_header=headers)
    new_count = 0

    for domain in domains:
        if domain in results:
            continue
        print(f"[CC] Querying {domain}...")
        results[domain] = query_common_crawl(
            f"*.{domain}/*",
            cdx_api=cdx_api,
            limit=limit,
            retries=retries,
            headers=headers,
        )
        new_count += 1
        time.sleep(delay)

    _save_results(output_file, results)
    print(f"[CC] Saved {len(results)} entries to {output_file} ({new_count} new)")
    return results
