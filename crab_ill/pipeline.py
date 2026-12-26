"""Main orchestration pipeline: discovery → queue → passive scan → httpx probe."""

from __future__ import annotations

import os
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Deque, Dict, List, Set

from .config import AppConfig
from .domain import extract_root_domain
from .storage import load_json, save_json
from .tools.discovery.common_crawl import discover_common_crawl_from_rules
from .tools.discovery.ddgs_crawl import extract_domain, run_ddgs_from_rules
from .tools.discovery.url_scan import discover_urlscan_from_rules
from .tools.probe.httpx_probe import run_httpx_probes
from .tools.recon.dnsx import scan_dnsx
from .tools.recon.passive_scan_crtsh import scan_crtsh
from .tools.recon.passive_scan_rdap import scan_rdap
from .tools.recon.passive_scan_whois import scan_whois


def _safe_call(fn: Callable[[str], Any], domain: str) -> Any:
    """Execute a single lookup function and capture exceptions as an error dict."""
    try:
        return fn(domain)
    except Exception as exc:
        return {"error": str(exc)}


def scan_domain(domain: str, workers: int) -> Dict[str, Any]:
    """Run RDAP, WHOIS, crt.sh, and DNSX lookups concurrently for one domain."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        rdap_future = pool.submit(_safe_call, scan_rdap, domain)
        whois_future = pool.submit(_safe_call, scan_whois, domain)
        crtsh_future = pool.submit(_safe_call, scan_crtsh, domain)
        dnsx_future = pool.submit(_safe_call, scan_dnsx, domain)

        return {
            "domain": domain,
            "rdap": rdap_future.result(),
            "whois": whois_future.result(),
            "crtsh": crtsh_future.result(),
            "dnsx": dnsx_future.result(),
        }


def enqueue_domain(
    queue: Deque[Dict[str, Any]],
    queued_domains: Set[str],
    raw_host: str,
    source_url: str,
    snippet: str,
) -> None:
    """Normalize a candidate host and add it to the scan queue if unseen."""
    domain = extract_root_domain(raw_host)
    if domain and domain not in queued_domains:
        queued_domains.add(domain)
        queue.append({
            "domain": domain,
            "source_url": source_url,
            "snippet": snippet,
            "depth": 0,
        })


def run_pipeline(cfg: AppConfig) -> None:
    """Run passive discovery, enrichment, and active probing using ``cfg``."""
    os.makedirs(cfg.files.json_dir, exist_ok=True)

    # 1. Passive discovery
    ddgs_data = run_ddgs_from_rules()
    urlscan_domains = discover_urlscan_from_rules()
    cc_domains = discover_common_crawl_from_rules(
        rules_file=cfg.files.rules_file,
        output_file=cfg.files.cc_output_file,
        limit=cfg.cc.limit,
        delay=cfg.cc.delay,
        retries=cfg.cc.retries,
        collinfo_url=cfg.cc.collinfo_url,
    )

    # 2. Load previous scans and merge unique domains
    all_results: List[Dict[str, Any]] = load_json(cfg.files.scan_output_file, [])
    scanned_domains: Set[str] = {r.get("domain", "") for r in all_results if r.get("domain")}
    queued_domains: Set[str] = set(scanned_domains)
    queue: Deque[Dict[str, Any]] = deque()

    for url, snippet in ddgs_data.items():
        enqueue_domain(queue, queued_domains, extract_domain(url), url, snippet)
    for dom in urlscan_domains:
        enqueue_domain(queue, queued_domains, dom, f"urlscan:{dom}", "Discovered via urlscan.io")
    for dom in cc_domains:
        enqueue_domain(queue, queued_domains, dom, f"commoncrawl:{dom}", "Discovered via Common Crawl")

    print(
        f"Queued {len(queue)} new domains "
        f"(DDGS URLs: {len(ddgs_data)}, urlscan: {len(urlscan_domains)}, "
        f"CommonCrawl: {len(cc_domains)}, skipped: {len(scanned_domains)})"
    )

    # 3. Passive enrichment with checkpointing in finally
    dnsx_map: Dict[str, Any] = load_json(cfg.files.dnsx_output_file, {})
    processed = 0

    try:
        while queue:
            item = queue.popleft()
            domain = item["domain"]
            depth = item["depth"]
            processed += 1

            print(f"[{processed}] Scanning {domain} (depth={depth})...")
            report = scan_domain(domain, workers=cfg.scan.workers)
            report["source_url"] = item["source_url"]
            report["snippet"] = item["snippet"]
            report["depth"] = depth
            all_results.append(report)
            dnsx_map[domain] = report["dnsx"]
            scanned_domains.add(domain)

            if depth == 0:
                added_pivots = 0
                for raw_name in report.get("crtsh", {}).get("names", []):
                    pivot_domain = extract_root_domain(raw_name)
                    if pivot_domain and pivot_domain not in queued_domains:
                        queued_domains.add(pivot_domain)
                        queue.append({
                            "domain": pivot_domain,
                            "source_url": f"crtsh-pivot:{domain}",
                            "snippet": f"Discovered via SSL SAN on {domain}",
                            "depth": 1,
                        })
                        added_pivots += 1
                        if added_pivots >= cfg.scan.max_pivots_per_seed:
                            break
                if added_pivots:
                    print(f"  -> Pivoted {added_pivots} new root domain(s) from crt.sh")

            if queue:
                time.sleep(cfg.scan.domain_delay)
    finally:
        save_json(cfg.files.scan_output_file, all_results)
        save_json(cfg.files.dnsx_output_file, dnsx_map)
        print(f"Saved {len(all_results)} total scan reports to {cfg.files.scan_output_file}")

    # 4. Active httpx probe on dnsx-confirmed active domains
    active_domains = sorted({
        r["domain"]
        for r in all_results
        if r.get("domain") and r.get("dnsx", {}).get("active")
    })
    run_httpx_probes(active_domains)
