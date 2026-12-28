"""Rule-based domain classifier and confidence scorer driven by search_rules.yaml."""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Pattern

import yaml

from .models import ClassificationResult


@dataclass
class CompiledRule:
    """Pre-compiled regex patterns and negative keywords for one category."""

    category: str
    patterns: List[Pattern[str]]
    negative_keywords: List[str]
    exclude_domains: List[str]


def load_compiled_rules(rules_path: str) -> List[CompiledRule]:
    """Load and compile category rules from a YAML file.

    Args:
        rules_path: Filesystem path to search_rules.yaml.

    Returns:
        List of CompiledRule objects ready for repeated classification calls.
    """
    with open(rules_path, "r", encoding="utf-8") as f:
        raw_rules = yaml.safe_load(f) or {}

    compiled: List[CompiledRule] = []
    for category, cfg in raw_rules.items():
        if not isinstance(cfg, dict):
            continue
        patterns = [
            re.compile(p, re.IGNORECASE)
            for p in cfg.get("patterns", [])
            if isinstance(p, str) and p.strip()
        ]
        negatives = [
            kw.strip().lower()
            for kw in cfg.get("negative_keywords", [])
            if isinstance(kw, str) and kw.strip()
        ]
        excludes = [
            dom.strip().lower()
            for dom in cfg.get("exclude_domains", [])
            if isinstance(dom, str) and dom.strip()
        ]
        compiled.append(
            CompiledRule(
                category=category,
                patterns=patterns,
                negative_keywords=negatives,
                exclude_domains=excludes,
            )
        )
    return compiled


def classify_text(
    domain: str,
    text: str,
    rules: List[CompiledRule],
) -> ClassificationResult:
    """Score a domain and associated snippet/metadata against compiled rules.

    Args:
        domain: Target domain name.
        text: Combined text to evaluate (URL, snippet, title, or discovery note).
        rules: List of compiled category rules from load_compiled_rules().

    Returns:
        ClassificationResult with the highest-scoring category and confidence (0.0-1.0).
    """
    haystack = f"{domain} {text}".strip()
    lowered = haystack.lower()

    best_category = None
    best_score = 0.0
    best_matches: List[str] = []
    any_negative = False

    for rule in rules:
        if not rule.patterns:
            continue

        matched = [p.pattern for p in rule.patterns if p.search(haystack)]
        if not matched:
            continue

        has_negative = any(kw in lowered for kw in rule.negative_keywords)
        if has_negative:
            any_negative = True

        # Score = ratio of matched patterns; heavily penalized on negative keywords
        score = len(matched) / len(rule.patterns)
        if has_negative:
            score *= 0.25

        if score > best_score:
            best_score = score
            best_category = rule.category
            best_matches = matched

    return ClassificationResult(
        category=best_category,
        confidence=round(min(best_score, 1.0), 2),
        matched_patterns=best_matches,
        negative_hit=any_negative and best_score < 0.5,
    )
