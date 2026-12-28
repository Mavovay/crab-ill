"""Uniform data models passed between discovery, enrichment, classification, and storage."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CandidateDomain:
    """Normalized candidate emitted by every discovery source."""

    domain: str
    source: str
    source_url: str = ""
    snippet: str = ""
    depth: int = 0
    discovered_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the candidate into a JSON-safe dictionary."""
        return asdict(self)


@dataclass
class ClassificationResult:
    """Rule-based category match and confidence score for a domain."""

    category: Optional[str] = None
    confidence: float = 0.0
    matched_patterns: List[str] = field(default_factory=list)
    negative_hit: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the classification result into a JSON-safe dictionary."""
        return asdict(self)


@dataclass
class ScanRecord:
    """Final normalized passive scan record saved to JSONL / DuckDB."""

    domain: str
    source: str
    source_url: str = ""
    snippet: str = ""
    depth: int = 0
    scanned_at: str = field(default_factory=utc_now_iso)
    classification: Dict[str, Any] = field(default_factory=dict)
    dnsx: Dict[str, Any] = field(default_factory=dict)
    asn: List[Dict[str, Any]] = field(default_factory=list)
    crtsh: Dict[str, Any] = field(default_factory=dict)
    rdap: Dict[str, Any] = field(default_factory=dict)
    whois: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the scan record into a JSON-safe dictionary."""
        return asdict(self)
