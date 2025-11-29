"""IOC normalization and scoring helpers."""
from __future__ import annotations

from datetime import datetime, timedelta


DOMAIN_TYPES = {"domain", "url"}
HASH_TYPES = {"sha1", "sha256", "sha512", "md5"}
IP_TYPES = {"ip", "ipv4", "ipv6"}


def normalize_ioc_value(ioc_type: str, value: str) -> str:
    """Normalize IOC values to improve matching and deduplication."""
    normalized = value.strip()
    ioc_type_lower = (ioc_type or "").lower()

    if ioc_type_lower in DOMAIN_TYPES or ioc_type_lower in HASH_TYPES:
        return normalized.lower()
    if ioc_type_lower in IP_TYPES:
        return normalized
    # default to stripping+lowercase for unknown textual IOC types
    return normalized.lower()


def compute_ioc_score(
    ioc_type: str,
    sources_count: int = 1,
    first_seen: datetime | None = None,
    last_seen: datetime | None = None,
) -> int:
    """Compute a heuristic IOC score between 0 and 100."""
    ioc_type_lower = (ioc_type or "").lower()
    base_scores = {
        "ip": 40,
        "ipv4": 40,
        "ipv6": 40,
        "domain": 40,
        "url": 40,
        "sha1": 60,
        "sha256": 60,
        "sha512": 60,
        "md5": 60,
    }
    base = base_scores.get(ioc_type_lower, 30)

    additional_sources = max(sources_count - 1, 0)
    source_bonus = min(additional_sources * 10, 30)

    recency_bonus = 0
    if last_seen:
        now = datetime.utcnow()
        if last_seen >= now - timedelta(days=7):
            recency_bonus = 10

    score = base + source_bonus + recency_bonus
    return max(0, min(100, int(score)))
