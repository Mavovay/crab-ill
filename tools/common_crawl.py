"""Passive Common Crawl CDX index client for domain and keyword discovery."""

import json
import os
import time
from typing import Any, Dict, Iterable, List, Set
from urllib.parse import urlparse
import requests
import config

from tools.ddgs_crawl import is_excluded_domain, load_rules


def load_existing(path: str) -> Dict[str, Any]:
    """Load existing Common Crawl results from disk if present.

    Args:
        path: Path to the JSON results file.

    Returns:
        Dictionary of previously saved results, or an empty dict.
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def get_latest_cdx_api() -> str:
    """Fetch the latest Common Crawl CDX index endpoint from collinfo.json.

    Returns:
        URL string of the newest available CDX API endpoint.
    """
    try:
        r = requests.get(config.COLLINFO_URL, headers=config.HEADERS, timeout=15)
        r.raise_for_status()
        indexes = r.json()
        if indexes and isinstance(indexes, list):
            return indexes[0]["cdx-api"]
    except requests.RequestException:
        pass
    return "https://index.commoncrawl.org/CC-MAIN-2026-44-index"


def _extract_host(url: str) -> str:
    """Extract lowercase hostname without port or 'www.' prefix from a URL."""
    host = urlparse(url).netloc.split(":")[0].strip().lower()
    host.removeprefix('www')
    return host


def query_common_crawl(
    pattern: str,
    cdx_api: str,
    limit: int = config.CC_LIMIT,
    retries: int = config.CC_RETRIES,
) -> Dict[str, Any]:
    """Query the Common Crawl CDX API for a URL or wildcard domain pattern.

    Args:
        pattern: CDX URL match pattern (e.g., '*gacor*' or '*.example.com/*').
        cdx_api: Base URL of the Common Crawl CDX endpoint.
        limit: Maximum number of CDX records to return.
        retries: Number of retry attempts on HTTP 429/503 or network errors.

    Returns:
        Dictionary containing matched records and extracted domains.
    """
    params = {"url": pattern, "output": "json", "limit": limit}
    for attempt in range(retries):
        try:
            r = requests.get(cdx_api, params=params, headers=config.HEADERS, timeout=20)
            if r.status_code == 404:
                return {"pattern": pattern, "count": 0, "domains": [], "records": []}
            if r.status_code in (429, 503):
                wait = 4 * (attempt + 1)
                print(f"[CC] Rate limited on {pattern}, waiting {wait}s...")
                time.sleep(wait)
                continue
            r.raise_for_status()

            records: List[Dict[str, Any]] = []
            domains: Set[str] = set()
            for line in r.text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    url = entry.get("url", "")
                    host = _extract_host(url)
                    if host:
                        domains.add(host)
                    records.append({
                        "url": url,
                        "status": entry.get("status"),
                        "mime": entry.get("mime"),
                        "timestamp": entry.get("timestamp"),
                        "redirect": entry.get("redirect", ""),
                    })
                except json.JSONDecodeError:
                    continue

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
    rules_file: str = config.RULES_FILE,
    output_file: str = config.CC_OUTPUT_FILE,
    limit: int = config.CC_LIMIT,
    delay: float = config.CC_DELAY,
) -> List[str]:
    """Discover candidate domains from Common Crawl using query tokens in YAML rules.

    Args:
        rules_file: Path to the YAML configuration file.
        output_file: Destination JSON path inside the JSON directory.
        limit: Maximum CDX records per keyword pattern.
        delay: Seconds to pause between consecutive API calls.

    Returns:
        Sorted list of unique non-excluded domains discovered via Common Crawl.
    """
    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
    results = load_existing(output_file)
    rules = load_rules(rules_file)
    cdx_api = get_latest_cdx_api()

    all_excluded: List[str] = []
    keywords: List[str] = []
    for cfg in rules.values():
        all_excluded.extend(cfg.get("exclude_domains", []))
        for q in cfg.get("queries", []):
            # Use clean single tokens longer than 3 chars for CDX domain wildcard matching
            for tok in q.lower().split():
                if ":" in tok or tok.startswith("-") or tok.isdigit() or len(tok) < 4:
                    continue
                if tok not in keywords:
                    keywords.append(tok)

    discovered: Set[str] = set()
    for kw in keywords:
        key = f"keyword:{kw}"
        if key not in results:
            print(f"[CC] Discovering domains matching *{kw}*...")
            results[key] = query_common_crawl(f"*{kw}*", cdx_api=cdx_api, limit=limit)
            time.sleep(delay)

        for dom in results[key].get("domains", []):
            if dom and not is_excluded_domain(dom, all_excluded):
                discovered.add(dom)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"[CC] Saved {len(results)} entries to {output_file} ({len(discovered)} domains)")
    return sorted(discovered)


def run_common_crawl(
    domains: Iterable[str],
    output_file: str = config.CC_OUTPUT_FILE,
    limit: int = config.CC_LIMIT,
    delay: float = config.CC_DELAY,
) -> Dict[str, Any]:
    """Query Common Crawl CDX records for a list of known domains.

    Args:
        domains: Iterable of domain names to look up.
        output_file: Destination JSON path inside the JSON directory.
        limit: Maximum CDX records per domain.
        delay: Seconds to pause between consecutive API calls.

    Returns:
        Merged dictionary of Common Crawl records keyed by domain.
    """
    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
    results = load_existing(output_file)
    cdx_api = get_latest_cdx_api()
    new_count = 0

    for domain in domains:
        if domain in results:
            continue
        print(f"[CC] Querying {domain}...")
        results[domain] = query_common_crawl(f"*.{domain}/*", cdx_api=cdx_api, limit=limit)
        new_count += 1
        time.sleep(delay)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"[CC] Saved {len(results)} entries to {output_file} ({new_count} new)")
    return results
