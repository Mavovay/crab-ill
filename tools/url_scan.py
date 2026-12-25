"""Passive urlscan.io discovery client for keyword and redirect lookups."""

import json
import os
import time
from typing import Any, Dict, Iterable, List, Set
import requests
import config

from tools.ddgs_crawl import is_excluded_domain, load_rules

def load_existing(path: str) -> Dict[str, Any]:
    """Load existing urlscan.io results from disk if present.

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


def query_urlscan_search(query: str, size: int = 20, retries: int = 3) -> Dict[str, Any]:
    """Execute a search query against the public urlscan.io search API.

    Args:
        query: Lucene-style search query for urlscan.io.
        size: Maximum number of scan hits to retrieve.
        retries: Number of retry attempts on HTTP 429 or transient errors.

    Returns:
        Dictionary containing matched hits, discovered domains, and redirect targets.
    """
    params = {"q": query, "size": size}
    for attempt in range(retries):
        try:
            r = requests.get(config.URLSCAN_API, params=params, headers=config.HEADERS, timeout=15)
            if r.status_code == 429:
                wait = 5 * (attempt + 1)
                print(f"[URLSCAN] Rate limited on {query!r}, waiting {wait}s...")
                time.sleep(wait)
                continue
            r.raise_for_status()
            payload = r.json()

            hits: List[Dict[str, Any]] = []
            discovered_domains: Set[str] = set()
            redirect_targets: Set[str] = set()

            for item in payload.get("results", []):
                task = item.get("task", {})
                page = item.get("page", {})
                task_dom = (task.get("domain") or "").lower().removeprefix("www.")
                page_dom = (page.get("domain") or "").lower().removeprefix("www.")

                if task_dom:
                    discovered_domains.add(task_dom)
                if page_dom:
                    discovered_domains.add(page_dom)
                if task_dom and page_dom and task_dom != page_dom:
                    redirect_targets.add(page_dom)

                hits.append({
                    "task_url": task.get("url"),
                    "task_domain": task_dom,
                    "page_url": page.get("url"),
                    "page_domain": page_dom,
                    "status": page.get("status"),
                    "ip": page.get("ip"),
                    "country": page.get("country"),
                    "title": page.get("title"),
                    "redirected": bool(task_dom and page_dom and task_dom != page_dom),
                })

            return {
                "query": query,
                "total": payload.get("total", len(hits)),
                "discovered_domains": sorted(discovered_domains),
                "redirect_targets": sorted(redirect_targets),
                "hits": hits,
            }
        except requests.RequestException as exc:
            if attempt == retries - 1:
                return {"query": query, "discovered_domains": [], "error": str(exc)}
            time.sleep(2)
    return {"query": query, "discovered_domains": [], "error": "max retries exceeded"}


def discover_urlscan_from_rules(
    rules_file: str = config.RULES_FILE,
    output_file: str = config.URLSCAN_OUTPUT_FILE,
    size: int = config.URLSCAN_SIZE,
    delay: float = config.URLSCAN_DELAY,
) -> List[str]:
    """Discover domains via urlscan.io using keywords from YAML rules.

    Args:
        rules_file: Path to the YAML configuration file.
        output_file: Destination JSON path inside the JSON directory.
        size: Maximum results per urlscan.io query.
        delay: Seconds to pause between consecutive API calls.

    Returns:
        Sorted list of unique non-excluded domains discovered from urlscan.io.
    """
    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
    results = load_existing(output_file)
    rules = load_rules(rules_file)

    all_excluded: List[str] = []
    search_terms: List[str] = []
    for cfg in rules.values():
        all_excluded.extend(cfg.get("exclude_domains", []))
        for q in cfg.get("queries", []):
            # Strip search operators like site: or -inurl: for urlscan page.title search
            clean = " ".join(tok for tok in q.split() if ":" not in tok).strip()
            if clean and clean not in search_terms:
                search_terms.append(clean)

    discovered: Set[str] = set()
    for term in search_terms:
        key = f"search:{term}"
        if key not in results:
            print(f"[URLSCAN] Discovering for {term!r}...")
            results[key] = query_urlscan_search(f'page.title:"{term}"', size=size)
            time.sleep(delay)

        for dom in results[key].get("discovered_domains", []):
            if dom and not is_excluded_domain(dom, all_excluded):
                discovered.add(dom)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"[URLSCAN] Saved {len(results)} entries to {output_file} ({len(discovered)} domains)")
    return sorted(discovered)


def run_urlscan(
    domains: Iterable[str],
    output_file: str = config.URLSCAN_OUTPUT_FILE,
    delay: float = 1.5,
) -> Dict[str, Any]:
    """Query urlscan.io for known domains to check scan history and redirects.

    Args:
        domains: Iterable of domain names to inspect.
        output_file: Destination JSON path inside the JSON directory.
        delay: Seconds to pause between consecutive API calls.

    Returns:
        Merged dictionary of urlscan.io results keyed by domain.
    """
    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
    results = load_existing(output_file)
    new_count = 0

    for domain in domains:
        if domain in results:
            continue
        print(f"[URLSCAN] Querying {domain}...")
        results[domain] = query_urlscan_search(
            f"task.domain:{domain} OR page.domain:{domain}",
            size=10,
        )
        new_count += 1
        time.sleep(delay)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"[URLSCAN] Saved {len(results)} entries to {output_file} ({new_count} new)")
    return results
