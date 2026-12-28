# Crab-ill

![Banner](./crab-ill_banner.png)

Crab-ill (*Crawl Web Illegal*) is a 100% passive Python OSINT pipeline that discovers, enriches, and classifies potentially illegal or restricted websites in Indonesia—including *judol* (online gambling), adult content, illegal online lending (*pinjol*), pirated streaming, and phishing/scam sites. Search targets and scoring rules live in `search_rules.yaml`.

It makes **no direct HTTP requests to discovered target domains** and requires **no API keys** for the core passive flow.

## How It Works

```mermaid
flowchart TD
    A["main.py (config.toml + cli.py)"] --> B["pipeline.py"]
    B --> C["Discovery: ddgs, urlscan.io, Common Crawl"]
    C --> D["Normalize & Dedupe (domain.py + storage.py)"]
    D --> E["DNS over DoH (dnsx.py)"]
    E --> F["IP Enrichment: ASN + Shodan InternetDB"]
    D --> G["Passive Recon: crt.sh, RDAP, WHOIS"]
    F --> H["Classify & Score (classifier.py)"]
    G --> H
    H --> I["Append JSONL (storage.py)"]
    I --> J["DuckDB Analysis / CSV (duckdb_report.py)"]

```

1. **Passive discovery.** Three unauthenticated sources feed candidate domains into the pipeline:
* **DuckDuckGo (`crab_ill/tools/discovery/ddgs_crawl.py`):** Queries every rule category via `ddgs` (configurable pages, region, delay, backend) and saves a merged URL-to-snippet JSON cache.
* **urlscan.io (`crab_ill/tools/discovery/url_scan.py`):** Queries the public search API with `page.title:"<term>"` and extracts hits, discovered domains, and redirect targets. Failed entries are retried on later runs instead of cached forever.
* **Common Crawl (`crab_ill/tools/discovery/common_crawl.py`):** Queries the CDX index using rule tokens and caches results by keyword.


2. **Normalization and deduplication.** `crab_ill/domain.py` strips wildcards (`*.`), ports, and leading `www.`, and preserves two-part Indonesian ccTLDs (`.co.id`, `.my.id`, `.ac.id`, `.or.id`, `.go.id`, `.web.id`, `.sch.id`, `.net.id`, `.biz.id`, `.desa.id`, `.mil.id`, `.ponpes.id`). Domains matching `exclude_domains` or already present in the output `.jsonl` file are skipped.
3. **Passive domain inspection.** For each queued domain:
* **`dnsx.py` runs first** over Cloudflare DNS-over-HTTPS (`A`, `AAAA`, `NS`, `MX`, `TXT`, `CNAME`), filtering records by numeric DNS type code and producing a flat `ips` list.
* **IP-dependent enrichment** runs only when `ips` is non-empty (cached per IP across the run to avoid redundant lookups on shared hosting/CDNs):
* **`asn.py`:** Team Cymru IP-to-ASN lookup over DoH for IPv4, with automatic RIPEstat fallback for IPv6 or missing records.
* **`internetdb_shodan.py`:** Free Shodan InternetDB lookup for open `ports`, `hostnames`, `cpes`, `tags`, and known `vulns`.


* **Concurrent passive lookups** run alongside IP enrichment: `passive_scan_crtsh.py` (per-call `Crtsh()` instance, newline-split SANs), `passive_scan_rdap.py` (rdap.org with retry/backoff), and `passive_scan_whois.py` (normalized JSON-safe fields).
* **Bounded pivoting:** For depth-0 seeds only, up to `MAX_PIVOTS_PER_SEED` new root domains extracted from `crt.sh` SANs are queued at depth 1 (respecting `--limit` if set).


4. **Classification and scoring.** `crab_ill/classifier.py` evaluates each domain and discovery snippet against compiled regex patterns and `negative_keywords` from `search_rules.yaml`, recording `category`, `confidence` (0.0–1.0), `matched_patterns`, and `negative_hit`.
5. **Crash-safe JSONL storage and reporting.** Each completed `ScanRecord` is appended immediately as one line to a `.jsonl` file via `crab_ill/storage.py`. `crab_ill/ui.py` renders progress (ASCII prefixes, `dots` spinner, bar, and summary table) to `stderr` via `rich`. `duckdb_report.py` reads the `.jsonl` file afterward to export flat CSVs or detect shared IP clusters.

## Tech Stack & Dependencies

- **Python 3.11+** (uses stdlib `tomllib` to load `config.toml`).
- **External binaries:** None required. `dnsx.py` queries Cloudflare DoH directly (no `dnspython` or ProjectDiscovery `dnsx` binary required).
- **API keys:** None required for the core passive flow.

| Package | Purpose |
| --- | --- |
| `ddgs` | DuckDuckGo discovery |
| `duckdb` | Offline SQL querying and CSV export from `.jsonl` |
| `httpx` | Cloudflare DoH, Team Cymru, and RIPEstat HTTP calls |
| `pycrtsh` | `crt.sh` certificate lookups |
| `python-whois` | WHOIS lookups |
| `PyYAML` | `search_rules.yaml` parsing |
| `requests` | urlscan.io, Common Crawl, RDAP, and Shodan InternetDB calls |
| `rich` | Terminal UI, spinner, progress bar, and summary table |

* **External binaries:** None required. `dnsx.py` queries Cloudflare DoH directly (no `dnspython` or ProjectDiscovery `dnsx` binary required).
* **API keys:** None required for the core passive flow.

## Project Structure

```text
crab-ill/
├── main.py                  # Thin CLI entrypoint (loads config.toml, merges flags, runs pipeline)
├── config.toml              # Non-secret runtime settings (paths, workers, delays, timeouts)
├── search_rules.yaml        # Detection categories, queries, regex patterns, excludes, negatives
├── duckdb_report.py         # Standalone DuckDB reader, CSV exporter, and shared-IP clustering
├── requirements.txt         # Pinned Python dependencies
├── crab_ill/
│   ├── __init__.py
│   ├── cli.py               # getopt CLI flag parser
│   ├── pipeline.py          # Orchestrates discovery, recon, pivoting, classification, and saving
│   ├── models.py            # CandidateDomain, ClassificationResult, and ScanRecord dataclasses
│   ├── domain.py            # Root-domain normalization, .id ccTLD handling, exclusions, defanging
│   ├── classifier.py        # Compiled YAML rule matching and confidence scoring
│   ├── storage.py           # Append-only JSONL read/write and resume helpers
│   ├── ui.py                # Rich terminal output (stderr, ASCII prefixes, spinner, summary)
│   └── tools/
│       ├── discovery/
│       │   ├── common_crawl.py
│       │   ├── ddgs_crawl.py
│       │   └── url_scan.py
│       └── recon/
│           ├── asn.py
│           ├── dnsx.py
│           ├── internetdb_shodan.py
│           ├── passive_scan_crtsh.py
│           ├── passive_scan_rdap.py
│           └── passive_scan_whois.py
└── output/                  # Generated JSONL, cache JSON, and CSV exports (gitignored)

```

## Installation & Setup

```bash
git clone <repository-url>
cd crab-ill
python -m venv .venv

```

Activate the virtual environment:

```powershell
# Windows PowerShell
.venv\Scripts\Activate.ps1

```

```bash
# macOS / Linux
source .venv/bin/activate

```

Install dependencies:

```bash
pip install -r requirements.txt

```

Run commands from the repository root so relative paths in `config.toml` (`search_rules.yaml`, `output/`) resolve properly.

## Configuration

Runtime settings live in `config.toml` (loaded once by `main.py` and passed down explicitly). Default sections:

```toml
[FILES]
RULES_FILE = "search_rules.yaml"
OUTPUT_FILE = "output/results.jsonl"
DDGS_OUTPUT_FILE = "output/ddgs_raw.json"
URLSCAN_OUTPUT_FILE = "output/urlscan_raw.json"
CC_OUTPUT_FILE = "output/commoncrawl_raw.json"

[SCAN]
WORKERS = 3
DOMAIN_DELAY = 1.0
MAX_PIVOTS_PER_SEED = 5
TIMEOUT = 15

[DDGS]
MAX_RESULTS = 20
MAX_PAGES = 10
DELAY = 2.0
REGION = "id-id"
SAFESEARCH = "off"
BACKEND = "auto"

[URLSCAN]
API_URL = "[https://urlscan.io/api/v1/search/](https://urlscan.io/api/v1/search/)"
SIZE = 20
DELAY = 1.5

```

## Usage

### CLI Flags

| Short | Long | Default | Description |
| --- | --- | --- | --- |
| `-p` | `--passive-scan` | Active | Run the passive discovery and inspection pipeline |
| `-n` | `--number-page N` | From `config.toml` (`10`) | Max DuckDuckGo result pages per query |
| `-l` | `--limit N` | Unlimited | Stop after scanning `N` domains (useful for quick tests) |
| `-r` | `--rules PATH` | `search_rules.yaml` | Override the YAML rules file path |
| `-c` | `--config PATH` | `config.toml` | Override the TOML config file path |
| `-o` | `--output PATH` | `output/results.jsonl` | Override the output JSONL file path |
| `-v` | `--verbose` | Off | Show per-query and per-domain error details |
| `-h` | `--help` | — | Print usage and exit |

### Quick Smoke Test

Run a small test first using a minimal rules file (1 query, 1 page, 3 domains):

```bash
python main.py -p -n 1 -l 3 -r test_rules.yaml -o output/test.jsonl -v

```

Full run using `config.toml` defaults:

```bash
python main.py -p

```

### Customizing `search_rules.yaml`

Categories define `queries`, `patterns` (regex), `exclude_domains`, and `negative_keywords`:

```yaml
pinjol_ilegal:
  queries:
    - "Pinjol Tidak Terdaftar OJK Langsung Cair"
  patterns:
    - '(pinjol|pinjaman\s*online)\s*(ilegal|tanpa\s*ktp|tanpa\s*ojk|langsung\s*cair)'
  exclude_domains:
    - "ojk.go.id"
    - "kompas.com"
  negative_keywords:
    - "satgas pasti"
    - "edukasi"
    - "kasus"

```

## Inspecting Results with DuckDB

Export a flat CSV and print shared-IP clusters directly from your JSONL output:

```bash
python duckdb_report.py output/results.jsonl output/summary.csv

```

Or query the `.jsonl` file directly:

```bash
duckdb -c "
SELECT
    domain,
    classification.category AS category,
    classification.confidence AS confidence,
    dnsx.active AS active,
    dnsx.ips AS ips
FROM read_json_auto('output/results.jsonl');
"

```

Find domains sharing the same IP address:

```bash
duckdb -c "
SELECT ip, COUNT(*) AS domain_count, list(domain) AS domains
FROM read_json_auto('output/results.jsonl'), UNNEST(dnsx.ips) AS t(ip)
GROUP BY ip
HAVING COUNT(*) > 1
ORDER BY domain_count DESC;
"

```

## Notes & Disclaimer

Use this tool strictly for authorized research, threat monitoring, and defensive analysis. Follow applicable laws and each upstream service's terms of use.

All enrichment is passive (no direct HTTP requests to target domains), though queries are sent to third-party public services (`ddgs`, `urlscan.io`, Common Crawl, Cloudflare DoH, Team Cymru, RIPEstat, Shodan InternetDB, `crt.sh`, and `[invalid URL]`). Treat all retrieved data as untrusted.

Keep `.env` files and raw scan outputs out of version control (`output/`, `*.json`, and `*.jsonl` should remain in `.gitignore`). Active HTTP probing is intentionally excluded from `crab-ill`.

## License

This project is licensed under the MIT License — see the [LICENSE](https://www.google.com/search?q=LICENSE) file for details.
