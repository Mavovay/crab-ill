# Crab-ill

![Banner](./crab-ill_banner.png)

Crab-ill or Crawl Web Illegal is a Python pipeline that discovers and inspects potentially illegal or restricted websites in Indonesia, including judol and online gambling, adult content, illegal online lending, and phishing or scam sites. It builds its search targets from rules in `search_rules.yaml`.

## How It Works

`main.py` runs five stages.

1. **Passive discovery.** Three sources run before any domain is scanned.
   - DuckDuckGo through the `ddgs` package (`tools/ddgs_crawl.py`). It searches every query in every category across 10 pages, requests 50 results per query, uses the `id-id` region, a one-week time limit, and the `duckduckgo,bing,brave` backends. It writes `JSON/ddgs_res.json` as a URL-to-snippet map.
   - urlscan.io through its public search API (`tools/url_scan.py`). It queries `page.title:"<term>"` for each cleaned query and saves hits, discovered domains, and redirect targets to `JSON/urlscan_res.json`.
   - Common Crawl through the CDX index (`tools/common_crawl.py`). It reads the latest index from `collinfo.json`, falling back to `CC-MAIN-2026-44-index`, then queries `*<token>*` for eligible single tokens longer than three characters, skipping tokens that contain a colon, start with a hyphen, or are numeric. It writes `JSON/commoncrawl_res.json`.

   Each stage merges with the JSON file from an earlier run when that file uses the same key: URL for DuckDuckGo, search term for urlscan.io, and keyword for Common Crawl.

2. **Normalization and de-duplication.** `extract_root_domain` lowercases the host, removes a leading `*.` wildcard and any port, and keeps the final two labels. It keeps three labels when the last label is `id` and the second-to-last label is one of `co`, `my`, `ac`, `or`, `go`, `web`, `sch`, `net`, `biz`, `desa`, `mil`, or `ponpes`, so `site.co.id` and `site.my.id` stay intact. Domains already present in `JSON/scan_results.json` enter a seen set and are not rescanned. New roots enter a FIFO queue with their source URL, snippet, and depth 0.

3. **Concurrent passive enrichment per domain.** `scan_domain` submits four lookups to a `ThreadPoolExecutor` sized by `config.SCAN_WORKERS` (4): RDAP through rdap.org, WHOIS through python-whois, certificates through crt.sh via pycrtsh, and DNS through dnspython (A, AAAA, NS, MX, TXT, CNAME). It waits for all four and stores one report with `rdap`, `whois`, `crtsh`, and `dnsx` keys. A failed lookup becomes an `error` field instead of aborting the run.

   crt.sh SAN pivoting runs only for depth-0 seeds. Each certificate name is reduced to a root domain, duplicates are dropped, and up to `MAX_PIVOTS_PER_SEED` (10) new roots enter the queue at depth 1. The pipeline does not pivot from depth-1 domains.

4. **Saving results.** Each completed report is appended to the in-memory list, and its DNS result is stored in a domain-to-DNS map. A `finally` block writes `JSON/scan_results.json` (the full report list) and `JSON/dnsx_res.json` (the DNS map) when the run finishes or is interrupted, so Ctrl+C or a network error still preserves completed work. `JSON/httpx_res.json` is rewritten after each active probe. Discovery files are written when their stage finishes.

5. **Active HTTP probing.** After the passive loop, domains whose `dnsx.active` is true, which means they have an A, AAAA, or CNAME record, are sorted and passed to `run_httpx_probes`. The prober skips domains already present in `JSON/httpx_res.json`. It tries HTTPS then HTTP, follows redirects, and records the final URL, status code, selected response headers, page title, promo keywords, tracker IDs for Google Analytics, GTM, AdSense, and Meta Pixel, a favicon mmh3 hash when the optional `mmh3` package is installed, links from `/link-alternatif`, a snippet from `/deposit`, and results from read-only checks of common paths for exposed env files, git config, application logs, phpMyAdmin or Adminer, SQL dumps, directory listings, source maps, and sitemaps. It saves after every domain.

## Tech Stack & Dependencies

- Python 3.10+ (no version is pinned in `requirements.txt`; the code uses standard library features available in 3.9+).
- Python packages, pinned in `requirements.txt`:

| Package | Version | Purpose |
|---|---|---|
| `ddgs` | 9.16.1 | DuckDuckGo search |
| `dnspython` | 2.8.0 | DNS record resolution |
| `httpx` | 0.28.1 | Active HTTP probing |
| `pycrtsh` | 0.3.17 | crt.sh certificate searches |
| `python-whois` | 0.9.6 | WHOIS lookups |
| `PyYAML` | 6.0.3 | `search_rules.yaml` parsing |
| `requests` | 2.34.2 | urlscan.io, Common Crawl, and RDAP HTTP calls |

- Optional `mmh3`: `tools/httpx_probe.py` imports it inside a try block. It is not in `requirements.txt`. Without it, favicon hashing is skipped and `favicon_mmh3` is `null`.
- External binaries: none. There is no ProjectDiscovery `dnsx` binary and no Go `httpx` dependency. `tools/dnsx.py` resolves DNS with dnspython, and `tools/httpx_probe.py` uses the PyPI `httpx` HTTP library. The module names `dnsx` and `httpx` refer to these local tools, not the Go binaries.
- API keys: none required. urlscan.io is called on its public search endpoint without authentication. crt.sh, rdap.org, Common Crawl, and DuckDuckGo are also unauthenticated. No `.env` file is needed. These services may rate-limit anonymous use; the code retries on HTTP 429 and 503 with backoff.

## Project Structure

```
crab-ill/
├── config.py
├── main.py
├── requirements.txt
├── search_rules.yaml
├── tools/
│   ├── __init__.py
│   ├── common_crawl.py
│   ├── ddgs_crawl.py
│   ├── dnsx.py
│   ├── httpx_probe.py
│   ├── passive_scan_crtsh.py
│   ├── passive_scan_rdap.py
│   ├── passive_scan_whois.py
│   └── url_scan.py
└── JSON/            # generated output, gitignored
```

## Installation & Setup

```bash
git clone <repository-url>
cd crab-ill
python -m venv .venv
```

Activate the environment:

```bash
# Windows PowerShell
.venv\Scripts\Activate.ps1

# macOS or Linux
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run from the repository root. `config.py` uses relative paths, and `RULES_FILE` defaults to `search_rules.yaml`, so starting from another directory breaks discovery.

No environment variables are required. No API key or `.env` file is used. Settings live in `config.py` and `search_rules.yaml`.

Important settings:

| Setting | Default | Effect |
|---|---|---|
| `SCAN_WORKERS` | `4` | Threads for the four lookups of one domain |
| `SCAN_DOMAIN_DELAY` | `2.0` | Seconds between queued domains |
| `MAX_PIVOTS_PER_SEED` | `10` | Maximum new crt.sh roots queued per seed |
| `DDGS_MAX_RESULTS` | `50` | DuckDuckGo results requested per query |
| `DDGS_DELAY` | `3.0` | Seconds between DuckDuckGo queries |
| `DDGS_PAGE` | `10` | Pages requested per query |
| `DDGS_REGION` | `id-id` | DuckDuckGo region |
| `DDGS_TIMELIMIT` | `w` | One-week recency filter |
| `URLSCAN_SIZE` | `20` | urlscan.io hits requested per query |
| `URLSCAN_DELAY` | `1.5` | Seconds between urlscan.io calls |
| `CC_LIMIT` | `30` | CDX records returned per keyword |
| `CC_DELAY` | `1.5` | Seconds between CDX calls |
| `HTTPX_TIMEOUT` | `10.0` | Per-request timeout for active probes |
| `HTTPX_DELAY` | `1.0` | Seconds between active probes |
| `HTTPX_VERIFY_SSL` | `False` | Disables TLS verification in active probes |
| `DNSX_TIMEOUT` | `5.0` | DNS resolver lifetime in seconds |

Retry constants are `RDAP_RETRIES=3`, `CRTSH_RETRIES=5`, and `CRTSH_RETRY_DELAY=10`. Other constants cover HTTP timeouts, DNS resolvers, headers, and output paths.

### Output paths

`config.py` sets `JSON_DIR` to `JSON`. The pipeline writes these files:

| File | Contents |
|---|---|
| `JSON/ddgs_res.json` | URL-to-snippet map from DuckDuckGo |
| `JSON/urlscan_res.json` | urlscan.io query results and discovered domains |
| `JSON/commoncrawl_res.json` | CDX records and domains per keyword |
| `JSON/scan_results.json` | Master list of per-domain reports |
| `JSON/dnsx_res.json` | Domain-to-DNS-result map |
| `JSON/httpx_res.json` | Active probe results per domain |

`config.py` also declares `EXPORT_DIR` (`result`), `SCREENSHOTS_DIR` (`screenshots`), `JSON/dossier_report.json`, and `JSON/dossier_ai_enriched.json`. The current `main.py` flow does not write those paths.

## Usage

Run from the repository root:

```bash
python main.py
```

The run prints discovery counts, then one line per queued domain with its depth and any crt.sh pivots. After the passive loop it probes active domains and prints HTTPX progress. Raw output lands in `JSON/`.

### Customizing `search_rules.yaml`

The file has four top-level categories: `judol`, `pornografi`, `pinjol_ilegal`, and `phishing_scam`. Each category can define:

- `queries`: search strings. DuckDuckGo uses them directly. urlscan.io uses them as `page.title` terms. Common Crawl splits them into single-token wildcards.
- `patterns`: case-insensitive regular expressions matched against the result title, URL, and snippet. A result must match at least one pattern when the category defines any. Only DuckDuckGo applies these.
- `exclude_domains`: skip a domain and its subdomains. All three discovery stages use the union of these lists across categories.
- `negative_keywords`: skip a result when any phrase appears in the title, URL, or snippet. Matching is case-insensitive and substring-based. Only DuckDuckGo applies these.

Example:

```yaml
pinjol_ilegal:
  queries:
    - "Pinjol Online Tanpa Bi Checking"
  patterns:
    - '(pinjol|pinjaman\s*online)\s*(ilegal|tanpa\s*bi\s*checking)'
  exclude_domains:
    - "ojk.go.id"
    - "kompas.com"
  negative_keywords:
    - "edukasi"
    - "kasus"
```

Patterns are regular expressions, so escape literal characters as needed. YAML single-quoted strings preserve backslashes.

### Output files and resume behavior

Output files live in `JSON/`, relative to the working directory. `.gitignore` excludes `*.json` and `JSON/`, so raw results stay out of version control.

Repeat runs behave like this:

- `JSON/scan_results.json` is the resume source for scanning. Its domains are added to the seen set before the queue is built, so the pipeline does not rescan them.
- `JSON/ddgs_res.json` merges by URL. DuckDuckGo reruns its queries, but already-seen URLs are not added again.
- `JSON/urlscan_res.json` and `JSON/commoncrawl_res.json` cache by search term and keyword. Entries already present are not re-queried.
- `JSON/httpx_res.json` caches by domain. Already-probed domains are skipped.
- `JSON/dnsx_res.json` is loaded, updated with current results, and rewritten at exit. It preserves prior entries, but it is not what skips domains; `scan_results.json` is.

To force a fresh scan of every discovered domain, delete `JSON/scan_results.json`. You can also clear the other cache files to re-query third-party services.

## Notes & Disclaimer

Use this tool only for authorized research, threat monitoring, and defensive analysis. Do not probe systems you do not have permission to test, and follow applicable law plus each service's terms.

Discovery sends queries and domains to third parties, including DuckDuckGo, urlscan.io, Common Crawl, crt.sh, rdap.org, and public DNS resolvers. Treat all returned data as untrusted and validate anything before acting on it.

Active probing sends read-only HTTP GET requests to domains that DNS resolution reports as active. It inspects public pages and common paths. It does not authenticate, exploit, or modify anything.

`HTTPX_VERIFY_SSL` defaults to `False`, so active probes do not validate TLS certificates. Keep that setting only when the tradeoff is acceptable, and enable verification for runs where certificate validation matters.

The passive loop is serial across domains; `SCAN_DOMAIN_DELAY` pauses between them. `SCAN_WORKERS` parallelizes only the four lookups for a single domain. If you see rate-limit messages or HTTP 429/503 responses, increase `DDGS_DELAY`, `URLSCAN_DELAY`, `CC_DELAY`, `SCAN_DOMAIN_DELAY`, or `HTTPX_DELAY`, or lower `RDAP_RETRIES` and `CRTSH_RETRIES` if a service is struggling.

Keep `.env` files and raw scan output out of git. `.gitignore` already ignores `.env`, `*.json`, and `JSON/`. Do not commit `JSON/scan_results.json`, `JSON/httpx_res.json`, or other raw reports. If a real secret appears in output, rotate it immediately.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
