"""Centralized configuration constants for discovery and passive scanning."""
import os

# Paths and output files
RULES_FILE = "search_rules.yaml"
JSON_DIR = "JSON"
EXPORT_DIR = "result"
SCREENSHOTS_DIR = "screenshots"

DDGS_OUTPUT_FILE = os.path.join(JSON_DIR, "ddgs_res.json")
URLSCAN_OUTPUT_FILE = os.path.join(JSON_DIR, "urlscan_res.json")
CC_OUTPUT_FILE = os.path.join(JSON_DIR, "commoncrawl_res.json")
DNSX_OUTPUT_FILE = os.path.join(JSON_DIR, "dnsx_res.json")
HTTPX_OUTPUT_FILE = os.path.join(JSON_DIR, "httpx_res.json")
SCAN_OUTPUT_FILE = os.path.join(JSON_DIR, "scan_results.json")
DOSSIER_REPORT_FILE = os.path.join(JSON_DIR, "dossier_report.json")
DOSSIER_AI_FILE = os.path.join(JSON_DIR, "dossier_ai_enriched.json")


# Shared HTTP settings
USER_AGENT = "passive-recon-tool/1.0"
HEADERS = {"User-Agent": USER_AGENT}
REQUEST_TIMEOUT = 15

# DuckDuckGo (ddgs) settings
DDGS_MAX_RESULTS = 50
DDGS_DELAY = 3.0
DDGS_TIMEOUT = 15
DDGS_PAGE = 10
DDGS_REGION = "id-id"
DDGS_SAFESEARCH = "off"
DDGS_TIMELIMIT = "w"
DDGS_BACKEND = "duckduckgo,bing,brave"

# urlscan.io settings
URLSCAN_API = "https://urlscan.io/api/v1/search/"
URLSCAN_SIZE = 20
URLSCAN_DOMAIN_SIZE = 10
URLSCAN_DELAY = 1.5
URLSCAN_RETRIES = 3

# Common Crawl CDX settings
COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"
CC_FALLBACK_CDX_API = "https://index.commoncrawl.org/CC-MAIN-2026-44-index"
CC_LIMIT = 30
CC_DELAY = 1.5
CC_RETRIES = 3
CC_TIMEOUT = 20

# DNSX (public DNS resolver) settings
DNSX_TIMEOUT = 5.0
DNSX_DELAY = 0.2
DNSX_RESOLVERS = ["1.1.1.1", "8.8.8.8"]

# HTTPX active probe settings
HTTPX_TIMEOUT = 10.0
HTTPX_DELAY = 1.0
HTTPX_VERIFY_SSL = False

# Passive scanner & pivoting settings
SCAN_WORKERS = 4
SCAN_DOMAIN_DELAY = 2.0
MAX_PIVOTS_PER_SEED = 10

RDAP_RETRIES = 3
CRTSH_RETRIES = 5
CRTSH_RETRY_DELAY = 10
