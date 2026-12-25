"""Active read-only HTTP probe using httpx for headers, trackers, favicon mmh3, and public paths."""

import base64
import json
import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urljoin

import httpx

import config

try:
    import mmh3
except ImportError:
    mmh3 = None

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
GA_RE = re.compile(r"\b(G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d+)\b")
GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{5,10})\b")
ADSENSE_RE = re.compile(r"\b(ca-pub-\d{10,20})\b")
META_PIXEL_RE = re.compile(r"fbq\(['\"]init['\"],\s*['\"](\d{10,20})['\"]")
HREF_RE = re.compile(r'href=["\'](https?://[^"\']+)["\']', re.IGNORECASE)

PROMO_KEYWORDS = (
    "gacor", "maxwin", "scatter", "rtp", "deposit", "withdraw",
    "togel", "slot", "bonus new member", "link alternatif", "pinjol",
)

DEEP_PATHS = {
    "DEEP_ENV": ("/.env", "/.env.bak", "/.env.production"),
    "DEEP_GIT": ("/.git/config", "/.git/HEAD"),
    "DEEP_LOG": ("/storage/logs/laravel.log", "/telescope", "/horizon", "/debug.log"),
    "DEEP_PMA": ("/phpmyadmin/", "/pma/", "/adminer.php"),
    "DEEP_SQL": ("/backup.sql", "/dump.sql", "/db.sql", "/database.sql"),
    "DEEP_DIRLIST": ("/assets/", "/uploads/", "/backup/", "/files/"),
    "SITEMAP": ("/sitemap.xml",),
}

SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', re.IGNORECASE)
SOURCEMAP_RE = re.compile(r"//#\s*sourceMappingURL=([^\s]+)")
ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,40}=", re.MULTILINE)


def load_existing_httpx(path: str) -> Dict[str, Any]:
    """Load previously saved httpx probe results from JSON.

    Args:
        path: Filesystem path to httpx_res.json.

    Returns:
        Dictionary keyed by domain, or an empty dict if unavailable.
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _extract_title(html: str) -> str:
    """Extract and clean the HTML <title> text."""
    match = TITLE_RE.search(html)
    if not match:
        return ""
    return " ".join(match.group(1).split())[:200]


def _extract_trackers(html: str) -> Dict[str, List[str]]:
    """Extract Google Analytics, GTM, AdSense, and Meta Pixel IDs from HTML."""
    return {
        "ga": sorted(set(GA_RE.findall(html))),
        "gtm": sorted(set(GTM_RE.findall(html))),
        "adsense": sorted(set(ADSENSE_RE.findall(html))),
        "meta_pixel": sorted(set(META_PIXEL_RE.findall(html))),
    }


def _compute_favicon_mmh3(client: httpx.Client, base_url: str) -> Optional[int]:
    """Fetch /favicon.ico and return its Shodan-compatible mmh3 hash."""
    if mmh3 is None:
        return None
    try:
        resp = client.get(urljoin(base_url, "/favicon.ico"), follow_redirects=True)
        if resp.status_code == 200 and resp.content:
            encoded = base64.encodebytes(resp.content)
            return mmh3.hash(encoded)
    except httpx.HTTPError:
        pass
    return None


def _read_head_text(client: httpx.Client, url: str, max_bytes: int = 4096) -> Dict[str, Any]:
    """Perform a read-only GET without redirects and read only the first max_bytes."""
    with client.stream("GET", url, follow_redirects=False) as resp:
        chunks = []
        total = 0
        if resp.status_code == 200:
            for chunk in resp.iter_bytes():
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_bytes:
                    break
        raw = b"".join(chunks)[:max_bytes]
        return {
            "status": resp.status_code,
            "content_type": resp.headers.get("content-type", ""),
            "text": raw.decode("utf-8", errors="replace"),
        }


def _is_valid_deep_match(code: str, content_type: str, body: str) -> bool:
    """Validate response content signatures to filter out HTML soft-404 catch-all pages."""
    ct = (content_type or "").lower()
    low = (body or "").lstrip().lower()
    looks_like_html = "text/html" in ct or low.startswith("<!doctype html") or low.startswith("<html")

    if code == "DEEP_ENV":
        return (not looks_like_html) and bool(ENV_LINE_RE.search(body))
    if code == "DEEP_GIT":
        return (not looks_like_html) and ("[core]" in low or "ref: refs/heads/" in low)
    if code == "DEEP_LOG":
        if looks_like_html:
            return "laravel telescope" in low or "laravel horizon" in low
        return any(sig in low for sig in ("local.error", "stack trace:", "exception", "[20"))
    if code == "DEEP_PMA":
        return "phpmyadmin" in low or "adminer" in low
    if code == "DEEP_SQL":
        return (not looks_like_html) and any(
            sig in low for sig in ("-- mysql dump", "-- mariadb dump", "-- phpmyadmin sql dump", "create table", "insert into")
        )
    if code == "DEEP_DIRLIST":
        return "index of /" in low or "<title>index of" in low
    if code == "DEEP_SOURCEMAP":
        return (not looks_like_html) and '"version"' in low and '"mappings"' in low
    if code == "SITEMAP":
        return "<urlset" in low or "<sitemapindex" in low
    return False


def _probe_sourcemap(client: httpx.Client, base_url: str, html: str) -> Dict[str, Any]:
    """Check up to 3 local JS bundles from homepage HTML for exposed .js.map sourcemaps."""
    checked_maps = []
    for src in SCRIPT_SRC_RE.findall(html)[:5]:
        js_url = urljoin(base_url, src)
        if not js_url.startswith(base_url):
            continue
        try:
            resp = client.get(js_url, follow_redirects=True)
            if resp.status_code != 200:
                continue
            tail = resp.text[-512:]
            m = SOURCEMAP_RE.search(tail)
            if m:
                map_url = urljoin(js_url, m.group(1).strip())
                checked_maps.append(map_url)
        except httpx.HTTPError:
            continue
        if len(checked_maps) >= 3:
            break

    last_res: Dict[str, Any] = {"status": 404, "valid": False}
    for map_url in checked_maps:
        try:
            head = _read_head_text(client, map_url)
            valid = head["status"] == 200 and _is_valid_deep_match("DEEP_SOURCEMAP", head["content_type"], head["text"])
            last_res = {"status": head["status"], "path": map_url, "valid": valid}
            if valid:
                last_res["snippet"] = head["text"][:300].strip()
                return last_res
        except httpx.HTTPError as exc:
            last_res = {"error": str(exc), "valid": False}
    return last_res


def _probe_deep_paths(client: httpx.Client, base_url: str, homepage_html: str = "") -> Dict[str, Any]:
    """Check read-only public paths for exposed configs, SQL dumps, dir listings, and sourcemaps."""
    findings: Dict[str, Any] = {}
    for code, paths in DEEP_PATHS.items():
        best: Dict[str, Any] = {"status": 404, "valid": False}
        for path in paths:
            try:
                head = _read_head_text(client, urljoin(base_url, path))
                valid = head["status"] == 200 and _is_valid_deep_match(code, head["content_type"], head["text"])
                best = {
                    "status": head["status"],
                    "path": path,
                    "valid": valid,
                }
                if valid:
                    best["snippet"] = head["text"][:500].strip()
                    break
                if head["status"] == 200:
                    # Record soft-404 status clearly without trusting it as a valid leak
                    best["soft_404"] = True
            except httpx.HTTPError as exc:
                best = {"error": str(exc), "valid": False}
        findings[code] = best

    findings["DEEP_SOURCEMAP"] = _probe_sourcemap(client, base_url, homepage_html)
    return findings


def probe_domain(domain: str) -> Dict[str, Any]:
    """Probe an active domain using httpx for headers, trackers, favicon, and public paths.

    Args:
        domain: Active root domain name.

    Returns:
        Dictionary containing HTTP metadata, trackers, favicon hash, and path checks.
    """
    result: Dict[str, Any] = {"domain": domain}

    with httpx.Client(
        timeout=config.HTTPX_TIMEOUT,
        headers=config.HEADERS,
        verify=config.HTTPX_VERIFY_SSL,
    ) as client:
        homepage_resp = None
        base_url = f"https://{domain}/"

        for scheme in ("https", "http"):
            candidate = f"{scheme}://{domain}/"
            try:
                homepage_resp = client.get(candidate, follow_redirects=True)
                base_url = f"{homepage_resp.url.scheme}://{homepage_resp.url.host}/"
                break
            except httpx.HTTPError:
                continue

        if homepage_resp is None:
            result["error"] = "unreachable over https and http"
            return result

        html = homepage_resp.text[:200000]
        lowered = html.lower()

        result["final_url"] = str(homepage_resp.url)
        result["status_code"] = homepage_resp.status_code
        result["headers"] = {
            "server": homepage_resp.headers.get("server", ""),
            "cf_ray": homepage_resp.headers.get("cf-ray", ""),
            "content_type": homepage_resp.headers.get("content-type", ""),
        }
        result["title"] = _extract_title(html)
        result["keywords_found"] = [kw for kw in PROMO_KEYWORDS if kw in lowered]
        result["trackers"] = _extract_trackers(html)
        result["favicon_mmh3"] = _compute_favicon_mmh3(client, base_url)

        # Check /link-alternatif for mirror links
        try:
            alt_resp = client.get(urljoin(base_url, "/link-alternatif"), follow_redirects=True)
            if alt_resp.status_code == 200:
                result["link_alternatif"] = sorted(set(HREF_RE.findall(alt_resp.text)))[:30]
        except httpx.HTTPError:
            pass

        # Check /deposit for public payment details (kept as text snippet for AI extraction)
        try:
            dep_resp = client.get(urljoin(base_url, "/deposit"), follow_redirects=True)
            if dep_resp.status_code == 200:
                result["deposit_snippet"] = " ".join(dep_resp.text.split())[:1500]
        except httpx.HTTPError:
            pass

        result["deep_paths"] = _probe_deep_paths(client, base_url, html)

    return result


def run_httpx_probes(
    domains: Iterable[str],
    output_file: str = config.HTTPX_OUTPUT_FILE,
    delay: float = config.HTTPX_DELAY,
) -> Dict[str, Any]:
    """Run httpx probes on active domains and save results incrementally to JSON.

    Args:
        domains: Iterable of active domain names.
        output_file: Destination JSON path inside the output directory.
        delay: Seconds to pause between consecutive domains.

    Returns:
        Merged dictionary of httpx probe results keyed by domain.
    """
    os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
    results = load_existing_httpx(output_file)
    new_count = 0

    for domain in domains:
        if domain in results:
            continue
        print(f"[HTTPX] Probing {domain}...")
        results[domain] = probe_domain(domain)
        new_count += 1

        # Save after each domain to avoid losing progress on interruption
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

        if delay > 0:
            time.sleep(delay)

    print(f"[HTTPX] Saved {len(results)} domains to {output_file} ({new_count} new)")
    return results