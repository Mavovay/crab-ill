"""Main orchestrator combining DDGS, urlscan.io, Common Crawl, RDAP, WHOIS, crt.sh, dnsx, and httpx."""

import json
import os
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Deque, Dict, List, Set

import config, tomllib
from tools.discovery.common_crawl import discover_common_crawl_from_rules
from tools.discovery.ddgs_crawl import extract_domain, run_ddgs_from_rules
from tools.recon.dnsx import scan_dnsx
from tools.probe.httpx_probe import run_httpx_probes
from tools.recon.passive_scan_crtsh import scan_crtsh
from tools.recon.passive_scan_rdap import scan_rdap
from tools.recon.passive_scan_whois import scan_whois
from tools.discovery.url_scan import discover_urlscan_from_rules

# Two-part Indonesian second-level domains to preserve when extracting root domains
ID_SLDS = {"co", "my", "ac", "or", "go", "web", "sch", "net", "biz", "desa", "mil", "ponpes"}


def load_existing_scans(path: str) -> List[Dict[str, Any]]:
    """Load previously completed domain scan reports from JSON.

    Args:
        path: Filesystem path to scan_results.json.

    Returns:
        List of existing scan report dictionaries, or an empty list.
    """
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_json(path: str, data: Any) -> None:
    """Write data to a JSON file using UTF-8 encoding.

    Args:
        path: Destination filesystem path.
        data: JSON-serializable object to write.
    """
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def extract_root_domain(hostname: str) -> str:
    """Normalize a hostname down to its registrable root domain.

    Args:
        hostname: Raw hostname, optional port, or wildcard SAN entry.

    Returns:
        Root domain string, or empty string if invalid.
    """
    # Strip wildcard prefix and any accidental port suffix before splitting labels
    host = hostname.strip().lower().removeprefix("*.").split(":", 1)[0]
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return ""
    # Preserve two-part Indonesian ccTLDs such as .co.id and .my.id
    if len(parts) >= 3 and parts[-1] == "id" and parts[-2] in ID_SLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _safe_call(fn: Callable[[str], Any], domain: str) -> Any:
    """Execute a single lookup function and capture exceptions as an error dict.

    Args:
        fn: Lookup callable accepting a domain string.
        domain: Root domain name passed to the lookup.

    Returns:
        Lookup result, or a dictionary containing the error message.
    """
    try:
        return fn(domain)
    except Exception as exc:
        return {"error": str(exc)}


def scan_domain(domain: str) -> Dict[str, Any]:
    """Run RDAP, WHOIS, crt.sh, and DNSX lookups concurrently for one domain.

    Args:
        domain: Root domain name to scan passively.

    Returns:
        Dictionary containing combined RDAP, WHOIS, crt.sh, and DNSX outputs.
    """
    with ThreadPoolExecutor(max_workers=config.SCAN_WORKERS) as pool:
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
    """Normalize a candidate host and add it to the scan queue if unseen.

    Args:
        queue: Active FIFO queue of domains waiting to be scanned.
        queued_domains: Set of domains already scanned or queued.
        raw_host: Hostname or domain extracted from a discovery source.
        source_url: Origin URL or discovery tag.
        snippet: Context snippet or discovery note.
    """
    domain = extract_root_domain(raw_host)
    if domain and domain not in queued_domains:
        queued_domains.add(domain)
        queue.append({
            "domain": domain,
            "source_url": source_url,
            "snippet": snippet,
            "depth": 0,
        })


def main() -> None:
    """Run passive discovery, passive enrichment, and active httpx probing on live domains."""
    os.makedirs(config.JSON_DIR, exist_ok=True)

    # Open config files
    with open("config.toml", "rb") as f:
        cfg = tomllib.load(f)

    # 1. Run all three passive discovery sources (each saves its own JSON)
    ddgs_data = run_ddgs_from_rules()
    urlscan_domains = discover_urlscan_from_rules()
    cc_domains = discover_common_crawl_from_rules(
        rules_file=cfg["FILES"]["RULES_FILE"],
        output_file=cfg["FILES"]["OUTPUT_FILE"],
        limit=cfg["CC"]["CC_LIMIT"],
        delay=cfg["CC"]["CC_DELAY"],
        retries=cfg["CC"].get("CC_RETRIES", 3),
        collinfo_url=cfg["CC"].get("COLLINFO_URL", "https://index.commoncrawl.org/collinfo.json"),
        headers=cfg.get("HTTP", {}).get("HEADERS"),
    )

    # 2. Load previous scans and merge unique domains from DDGS, urlscan.io, and Common Crawl
    all_results: List[Dict[str, Any]] = load_existing_scans(config.SCAN_OUTPUT_FILE)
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

    # 3. Load existing DNSX map so prior records are preserved across runs
    processed = 0
    dnsx_map: Dict[str, Any] = {}
    if os.path.exists(config.DNSX_OUTPUT_FILE):
        try:
            with open(config.DNSX_OUTPUT_FILE, "r", encoding="utf-8") as f:
                loaded_dnsx = json.load(f)
                if isinstance(loaded_dnsx, dict):
                    dnsx_map = loaded_dnsx
        except (json.JSONDecodeError, OSError):
            pass

    # Save results even if interrupted (e.g., Ctrl+C or unexpected network error)
    try:
        while queue:
            item = queue.popleft()
            domain = item["domain"]
            depth = item["depth"]
            processed += 1

            print(f"[{processed}] Scanning {domain} (depth={depth})...")
            report = scan_domain(domain)
            report["source_url"] = item["source_url"]
            report["snippet"] = item["snippet"]
            report["depth"] = depth
            all_results.append(report)
            dnsx_map[domain] = report["dnsx"]
            scanned_domains.add(domain)

            # Pivot only from depth-0 seeds to avoid unbounded expansion
            if depth == 0:
                crt_names = report.get("crtsh", {}).get("names", [])
                added_pivots = 0
                for raw_name in crt_names:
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
                        if added_pivots >= config.MAX_PIVOTS_PER_SEED:
                            break
                if added_pivots:
                    print(f"  -> Pivoted {added_pivots} new root domain(s) from crt.sh")

            if queue:
                time.sleep(config.SCAN_DOMAIN_DELAY)
    finally:
        save_json(config.SCAN_OUTPUT_FILE, all_results)
        save_json(config.DNSX_OUTPUT_FILE, dnsx_map)
        print(f"Saved {len(all_results)} total scan reports to {config.SCAN_OUTPUT_FILE}")

    # 4. Run active httpx probe only on domains confirmed active by dnsx
    active_domains = sorted({
        r["domain"]
        for r in all_results
        if r.get("domain") and r.get("dnsx", {}).get("active")
    })
    run_httpx_probes(active_domains)


if __name__ == "__main__":
    main()
