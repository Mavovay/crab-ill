"""Typed config loader matching root config.toml."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FilesConfig:
    rules_file: str
    json_dir: str
    export_dir: str


@dataclass(frozen=True)
class DiscoveryOutputsConfig:
    ddgs_output_file: str
    urlscan_output_file: str
    cc_output_file: str
    dnsx_output_file: str
    httpx_output_file: str
    scan_output_file: str
    dossier_report_file: str
    dossier_ai_file: str


@dataclass(frozen=True)
class HttpConfig:
    user_agent: str
    headers: dict[str, str]
    request_timeout: int


@dataclass(frozen=True)
class DdgConfig:
    max_results: int
    delay: float
    timeout: int
    page: int
    region: str
    safesearch: str
    timelimit: str
    backend: str


@dataclass(frozen=True)
class UrlscanConfig:
    api: str
    size: int
    domain_size: int
    delay: float
    retries: int


@dataclass(frozen=True)
class CommonCrawlConfig:
    collinfo_url: str
    fallback_cdx_api: str
    limit: int
    delay: float
    retries: int
    timeout: int


@dataclass(frozen=True)
class DnsxConfig:
    timeout: float
    delay: float
    resolvers: list[str]


@dataclass(frozen=True)
class HttpxConfig:
    timeout: float
    delay: float
    verify_ssl: bool


@dataclass(frozen=True)
class ScanConfig:
    workers: int
    domain_delay: float
    max_pivots_per_seed: int
    rdap_retries: int
    crtsh_retries: int
    crtsh_retry_delay: int


@dataclass(frozen=True)
class AppConfig:
    files: FilesConfig
    discovery: DiscoveryOutputsConfig
    http: HttpConfig
    ddg: DdgConfig
    urlscan: UrlscanConfig
    cc: CommonCrawlConfig
    dnsx: DnsxConfig
    httpx: HttpxConfig
    scan: ScanConfig


def load_config(path: str | Path = "config.toml") -> AppConfig:
    """Load ``config.toml`` once and return a typed ``AppConfig``."""
    with Path(path).open("rb") as f:
        raw = tomllib.load(f)

    files = raw["FILES"]
    disc = raw["DISCOVERY"]
    http = raw["HTTP"]
    ddg = raw["DDG"]
    urlscan = raw["URLSCAN"]
    cc = raw["CC"]
    dnsx = raw["DNSX"]
    httpx = raw["HTTPX"]
    scan = raw["SCAN"]

    return AppConfig(
        files=FilesConfig(
            rules_file=files["RULES_FILE"],
            json_dir=files["JSON_DIR"],
            export_dir=files["EXPORT_DIR"],
        ),
        discovery=DiscoveryOutputsConfig(
            ddgs_output_file=disc["DDGS_OUTPUT_FILE"],
            urlscan_output_file=disc["URLSCAN_OUTPUT_FILE"],
            cc_output_file=disc["CC_OUTPUT_FILE"],
            dnsx_output_file=disc["DNSX_OUTPUT_FILE"],
            httpx_output_file=disc["HTTPX_OUTPUT_FILE"],
            scan_output_file=disc["SCAN_OUTPUT_FILE"],
            dossier_report_file=disc["DOSSIER_REPORT_FILE"],
            dossier_ai_file=disc["DOSSIER_AI_FILE"],
        ),
        http=HttpConfig(
            user_agent=http["USER_AGENT"],
            headers=dict(http["HEADERS"]),
            request_timeout=http["REQUEST_TIMEOUT"],
        ),
        ddg=DdgConfig(
            max_results=ddg["DDGS_MAX_RESULTS"],
            delay=ddg["DDGS_DELAY"],
            timeout=ddg["DDGS_TIMEOUT"],
            page=ddg["DDGS_PAGE"],
            region=ddg["DDGS_REGION"],
            safesearch=ddg["DDGS_SAFESEARCH"],
            timelimit=ddg["DDGS_TIMELIMIT"],
            backend=ddg["DDGS_BACKEND"],
        ),
        urlscan=UrlscanConfig(
            api=urlscan["URLSCAN_API"],
            size=urlscan["URLSCAN_SIZE"],
            domain_size=urlscan["URLSCAN_DOMAIN_SIZE"],
            delay=urlscan["URLSCAN_DELAY"],
            retries=urlscan["URLSCAN_RETRIES"],
        ),
        cc=CommonCrawlConfig(
            collinfo_url=cc["COLLINFO_URL"],
            fallback_cdx_api=cc["CC_FALLBACK_CDX_API"],
            limit=cc["CC_LIMIT"],
            delay=cc["CC_DELAY"],
            retries=cc["CC_RETRIES"],
            timeout=cc["CC_TIMEOUT"],
        ),
        dnsx=DnsxConfig(
            timeout=dnsx["DNSX_TIMEOUT"],
            delay=dnsx["DNSX_DELAY"],
            resolvers=list(dnsx["DNSX_RESOLVERS"]),
        ),
        httpx=HttpxConfig(
            timeout=httpx["HTTPX_TIMEOUT"],
            delay=httpx["HTTPX_DELAY"],
            verify_ssl=httpx["HTTPX_VERIFY_SSL"],
        ),
        scan=ScanConfig(
            workers=scan["SCAN_WORKERS"],
            domain_delay=scan["SCAN_DOMAIN_DELAY"],
            max_pivots_per_seed=scan["MAX_PIVOTS_PER_SEED"],
            rdap_retries=scan["RDAP_RETRIES"],
            crtsh_retries=scan["CRTSH_RETRIES"],
            crtsh_retry_delay=scan["CRTSH_RETRY_DELAY"],
        ),
    )
