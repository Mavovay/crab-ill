"""Passive discovery, domain inspection, classification, and JSONL persistence pipeline."""

import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

from . import ui
from .classifier import classify_text, load_compiled_rules
from .domain import extract_root_domain, is_excluded_domain
from .models import CandidateDomain, ScanRecord
from .storage import append_jsonl, load_seen_domains
from .tools.discovery.common_crawl import discover_common_crawl_from_rules  # adjust path if needed
from .tools.discovery.ddgs_crawl import run_ddgs_from_rules
from .tools.recon.asn import scan_asn_from_ips
from .tools.recon.dnsx import scan_dnsx
from .tools.recon.internetdb_shodan import scan_internetdb_ips  # adjust name if needed
from .tools.recon.passive_scan_crtsh import scan_crtsh
from .tools.recon.passive_scan_rdap import scan_rdap
from .tools.recon.passive_scan_whois import scan_whois
from .tools.discovery.url_scan import discover_urlscan_from_rules


def _safe_call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:
    """Run a recon lookup safely and capture unexpected exceptions as an error dict."""
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _enrich_ips(
    ips: List[str],
    asn_cache: Dict[str, Dict[str, Any]],
    idb_cache: Dict[str, Dict[str, Any]],
    timeout: int = 15,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Run ASN and Shodan InternetDB lookups only for uncached IPs returned by dnsx."""
    unique_ips = sorted({ip.strip() for ip in ips if ip and ip.strip()})
    if not unique_ips:
        return [], []

    missing_asn = [ip for ip in unique_ips if ip not in asn_cache]
    if missing_asn:
        for row in scan_asn_from_ips(missing_asn, timeout=float(timeout)):
            if row.get("ip"):
                asn_cache[row["ip"]] = row

    missing_idb = [ip for ip in unique_ips if ip not in idb_cache]
    if missing_idb:
        for row in scan_internetdb_ips(missing_idb, delay=0.5, timeout=timeout):
            if row.get("ip"):
                idb_cache[row["ip"]] = row

    return (
        [asn_cache[ip] for ip in unique_ips if ip in asn_cache],
        [idb_cache[ip] for ip in unique_ips if ip in idb_cache],
    )


def _inspect_domain(
    domain: str,
    workers: int,
    timeout: int,
    asn_cache: Dict[str, Dict[str, Any]],
    idb_cache: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Run dnsx first, then IP-dependent lookups (ASN + InternetDB) and passive WHOIS/RDAP/crt.sh."""
    dnsx_res = _safe_call(scan_dnsx, domain, timeout=float(timeout))
    ips: List[str] = dnsx_res.get("ips", [])

    with ThreadPoolExecutor(max_workers=workers) as pool:
        crtsh_future = pool.submit(_safe_call, scan_crtsh, domain)
        rdap_future = pool.submit(_safe_call, scan_rdap, domain, timeout=timeout)
        whois_future = pool.submit(_safe_call, scan_whois, domain)
        ip_future = pool.submit(_enrich_ips, ips, asn_cache, idb_cache, timeout) if ips else None

        asn_res, idb_res = ip_future.result() if ip_future else ([], [])

        return {
            "dnsx": dnsx_res,
            "crtsh": crtsh_future.result(),
            "rdap": rdap_future.result(),
            "whois": whois_future.result(),
            "asn": asn_res,
            "internetdb": idb_res,
        }


def run_pipeline(
    cfg: Dict[str, Any],
    mode: str = "passive",
    limit: Optional[int] = None,
    verbose: bool = False,
) -> None:
    """Execute the full passive crab-ill pipeline with Rich progress output."""
    rules_file = cfg["FILES"]["RULES_FILE"]
    output_file = cfg["FILES"]["OUTPUT_FILE"]
    scan_cfg = cfg["SCAN"]
    ddgs_cfg = cfg["DDGS"]
    urlscan_cfg = cfg["URLSCAN"]

    compiled_rules = load_compiled_rules(rules_file)
    all_excluded = [dom for rule in compiled_rules for dom in rule.exclude_domains]

    ui.header(mode=mode, rules_file_path=rules_file, category_count=len(compiled_rules))

    # 1. Discovery stage
    ui.stage_marker(1, 3, "Discovery")
    ddgs_data = run_ddgs_from_rules(
        rules_file=rules_file,
        output_file=cfg["FILES"]["DDGS_OUTPUT_FILE"],
        max_results=ddgs_cfg["MAX_RESULTS"],
        max_pages=ddgs_cfg["MAX_PAGES"],
        delay=ddgs_cfg["DELAY"],
        timeout=scan_cfg["TIMEOUT"],
        region=ddgs_cfg["REGION"],
        safesearch=ddgs_cfg["SAFESEARCH"],
        backend=ddgs_cfg["BACKEND"],
        verbose=verbose,
    )
    ui.discovery_line("ddgs", len(ddgs_data))

    urlscan_domains = discover_urlscan_from_rules(
        rules_file=rules_file,
        output_file=cfg["FILES"]["URLSCAN_OUTPUT_FILE"],
        api_url=urlscan_cfg["API_URL"],
        size=urlscan_cfg["SIZE"],
        delay=urlscan_cfg["DELAY"],
        timeout=scan_cfg["TIMEOUT"],
        verbose=verbose,
    )
    ui.discovery_line("urlscan.io", len(urlscan_domains))

    cc_domains = discover_common_crawl_from_rules(
        rules_file=rules_file,
        output_file=cfg["FILES"]["CC_OUTPUT_FILE"],
    )  # adjust args if needed
    ui.discovery_line("commoncrawl", len(cc_domains))

    # Merge, normalize, and deduplicate against already-saved JSONL records
    seen = load_seen_domains(output_file)
    queued: Set[str] = set(seen)
    queue: Deque[CandidateDomain] = deque()

    def enqueue(raw_host: str, source: str, source_url: str, snippet: str, depth: int = 0) -> bool:
        root = extract_root_domain(raw_host)
        if not root or root in queued or is_excluded_domain(root, all_excluded):
            return False
        queued.add(root)
        queue.append(
            CandidateDomain(
                domain=root,
                source=source,
                source_url=source_url,
                snippet=snippet,
                depth=depth,
            )
        )
        return True

    for url, snippet in ddgs_data.items():
        enqueue(url, "ddgs", url, snippet)
    for dom in urlscan_domains:
        enqueue(dom, "urlscan", f"urlscan:{dom}", "Discovered via urlscan.io")
    for dom in cc_domains:
        enqueue(dom, "commoncrawl", f"commoncrawl:{dom}", "Discovered via Common Crawl")

    if limit is not None and len(queue) > limit:
        queue = deque(list(queue)[:limit])

    ui.result(f"{len(queue)} unique domain(s) queued ({len(seen)} already saved)")
    ui.console.print()

    # 2. Domain inspection + classification + incremental JSONL persistence
    ui.stage_marker(2, 3, "Domain Inspection")
    scanned_count = 0
    active_count = 0
    pivoted_count = 0
    error_count = 0
    max_pivots = int(scan_cfg["MAX_PIVOTS_PER_SEED"])
    delay = float(scan_cfg["DOMAIN_DELAY"])
    asn_cache: Dict[str, Dict[str, Any]] = {}
    idb_cache: Dict[str, Dict[str, Any]] = {}

    with ui.make_progress() as progress:
        task = progress.add_task("starting...", total=len(queue))

        while queue:
            candidate = queue.popleft()
            progress.update(task, description=f"inspecting {candidate.domain}")

            enriched = _inspect_domain(
                domain=candidate.domain,
                workers=int(scan_cfg["WORKERS"]),
                timeout=int(scan_cfg["TIMEOUT"]),
                asn_cache=asn_cache,
                idb_cache=idb_cache,
            )

            # Classify before saving to JSONL
            classification = classify_text(
                domain=candidate.domain,
                text=f"{candidate.source_url} {candidate.snippet}",
                rules=compiled_rules,
            )

            record = ScanRecord(
                domain=candidate.domain,
                source=candidate.source,
                source_url=candidate.source_url,
                snippet=candidate.snippet,
                depth=candidate.depth,
                classification=classification.to_dict(),
                dnsx=enriched["dnsx"],
                asn=enriched["asn"],
                crtsh=enriched["crtsh"],
                rdap=enriched["rdap"],
                whois=enriched["whois"],
            )
            payload = record.to_dict()
            payload["internetdb"] = enriched["internetdb"]
            append_jsonl(output_file, payload)

            scanned_count += 1
            if enriched["dnsx"].get("active"):
                active_count += 1
            if not all(
                enriched[k].get("ok", True)
                for k in ("dnsx", "crtsh", "rdap", "whois")
            ):
                error_count += 1
                ui.err(f"partial error on {candidate.domain}", verbose=verbose)

            # Depth-1 pivoting from crt.sh SANs (respecting --limit if set)
            if candidate.depth == 0 and (limit is None or scanned_count + len(queue) < limit):
                added = 0
                for san in enriched["crtsh"].get("names", []):
                    if enqueue(
                        san,
                        source="crtsh-pivot",
                        source_url=f"crtsh:{candidate.domain}",
                        snippet=f"Discovered via SSL SAN on {candidate.domain}",
                        depth=1,
                    ):
                        added += 1
                        pivoted_count += 1
                        if added >= max_pivots:
                            break
                        if limit is not None and scanned_count + len(queue) >= limit:
                            break
                if added:
                    progress.update(task, total=scanned_count + len(queue))

            progress.advance(task)
            if queue and delay > 0:
                time.sleep(delay)

        progress.update(task, description="done")

    ui.console.print()

    # 3. Summary stage
    ui.stage_marker(3, 3, "Summary")
    ui.summary(
        total_scanned=scanned_count,
        active_count=active_count,
        pivoted_count=pivoted_count,
        error_count=error_count,
        output_path=output_file,
        duckdb_hint=(
            f"Inspect: duckdb -c \"SELECT domain, classification.category, "
            f"dnsx.active FROM read_json_auto('{output_file}');\""
        ),
    )
