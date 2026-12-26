"""DuckDuckGo search crawler that reads categorized rules from YAML."""

import json
import os
import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import yaml
from ddgs import DDGS


def extract_domain(url: str) -> str:
    """Extract a normalized lowercase hostname from a URL string.

    Args:
        url: Raw URL or domain string.

    Returns:
        Lowercase hostname without port or leading 'www.'.
    """
    parsed = urlparse(url)
    host = parsed.netloc or parsed.path.split("/")[0]
    host = host.split(":", 1)[0].strip().lower()
    return host.removeprefix("www.")


def is_excluded_domain(domain: str, exclude_domains: List[str]) -> bool:
    """Check whether a domain matches or is a subdomain of an excluded domain.

    Args:
        domain: Target domain to check.
        exclude_domains: List of allowlisted/excluded root domains.

    Returns:
        True if the domain should be skipped, False otherwise.
    """
    for excl in exclude_domains:
        excl = excl.strip().lower()
        if domain == excl or domain.endswith("." + excl):
            return True
    return False


def has_negative_keyword(text: str, negative_keywords: List[str]) -> bool:
    """Check whether text contains any negative/false-positive keyword.

    Args:
        text: Combined title, URL, and snippet text.
        negative_keywords: List of case-insensitive exclusion phrases.

    Returns:
        True if any negative keyword is present, False otherwise.
    """
    lowered = text.lower()
    return any(kw.lower() in lowered for kw in negative_keywords)


def load_rules(path: str) -> Dict[str, Any]:
    """Load search categories, queries, and filters from a YAML file.

    Args:
        path: Filesystem path to the YAML rules file.

    Returns:
        Parsed dictionary of category rules.
    """
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_existing_results(path: str) -> Dict[str, str]:
    """Load previously saved URL-to-snippet mappings from a JSON file.

    Args:
        path: Path to the existing JSON file.

    Returns:
        Dictionary mapping URLs to snippets, or an empty dict if unavailable.
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def run_ddgs_from_rules(
    rules_file: str,
    output_file: str,
    max_results: int = 20,
    max_pages: int = 10,
    delay: float = 2.0,
    timeout: int = 15,
    timelimit: Optional[str] = None,
    region: str = "id-id",
    safesearch: str = "off",
    backend: str = "auto",
    verbose: bool = False,
) -> Dict[str, str]:
    """Run DuckDuckGo searches from YAML rules and merge results into JSON.

    Args:
        rules_file: Path to the YAML rules file.
        output_file: Destination JSON path for discovered URLs.
        max_results: Maximum results requested per query page.
        max_pages: Maximum number of result pages to pull per query.
        delay: Seconds to sleep between consecutive queries.
        timeout: HTTP timeout passed to the DDGS client.
        timelimit: Optional recency filter ('d', 'w', 'm', 'y').
        region: Search region code (e.g., 'id-id').
        safesearch: SafeSearch mode ('on', 'moderate', 'off').
        backend: DDGS backend selector.
        verbose: Print per-query failure details when True.

    Returns:
        Merged dictionary mapping discovered URLs to snippets.
    """
    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
    results_map: Dict[str, str] = load_existing_results(output_file)
    initial_count = len(results_map)

    ddgs = DDGS(timeout=timeout)
    first_query = True
    rules = load_rules(rules_file)

    try:
        for category, cfg in rules.items():
            queries = cfg.get("queries", [])
            raw_patterns = cfg.get("patterns", [])
            exclude_domains = cfg.get("exclude_domains", [])
            negative_keywords = cfg.get("negative_keywords", [])

            # Pre-compile regex patterns once per category
            compiled_patterns = [re.compile(p, re.IGNORECASE) for p in raw_patterns]

            for query in queries:
                for page in range(1, max_pages + 1):
                    if not first_query:
                        time.sleep(delay)
                    first_query = False

                    try:
                        res = ddgs.text(
                            query,
                            max_results=max_results,
                            page=page,
                            region=region,
                            safesearch=safesearch,
                            timelimit=timelimit,
                            backend=backend,
                        )
                    except Exception as exc:
                        if verbose:
                            print(f"[DDGS:{category}] query {query!r} (page {page}) failed: {exc}")
                        break

                    if not res:
                        break

                    for item in res:
                        url = (item.get("href") or "").strip()
                        title = (item.get("title") or "").strip()
                        snippet = (item.get("body") or "").strip()
                        if not url:
                            continue

                        domain = extract_domain(url)
                        if not domain or is_excluded_domain(domain, exclude_domains):
                            continue

                        haystack = f"{title} {url} {snippet}"
                        if has_negative_keyword(haystack, negative_keywords):
                            continue

                        if compiled_patterns and not any(p.search(haystack) for p in compiled_patterns):
                            continue

                        if url not in results_map:
                            results_map[url] = snippet
    finally:
        # Always persist partial progress even if interrupted by Ctrl+C
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(results_map, f, indent=2, ensure_ascii=False)

    added = len(results_map) - initial_count
    print(f"[DDGS] Total URLs: {len(results_map)} (added {added} new)")
    return results_map
