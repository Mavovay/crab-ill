"""Domain normalization helpers."""

from __future__ import annotations

# Two-part Indonesian second-level domains to preserve when extracting root domains
ID_SLDS = {
    "co", "my", "ac", "or", "go", "web",
    "sch", "net", "biz", "desa", "mil", "ponpes",
}


def extract_root_domain(hostname: str) -> str:
    """Normalize a hostname down to its registrable root domain."""
    host = hostname.strip().lower().removeprefix("*.").split(":", 1)[0]
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and parts[-1] == "id" and parts[-2] in ID_SLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
