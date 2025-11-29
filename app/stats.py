"""Statistics helpers for IOC analytics.

This module provides functions to compute various statistics about IOCs
in the database, such as counts by type, score bands, and source linkage.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from . import models


def get_total_ioc_count(db: Session) -> int:
    """Get the total number of IOCs in the database.

    Args:
        db: Database session.

    Returns:
        Total count of IOC records.
    """
    return db.query(func.count(models.IOC.id)).scalar() or 0


def get_ioc_counts_by_type(db: Session) -> dict[str, int]:
    """Get IOC counts grouped by type.

    Args:
        db: Database session.

    Returns:
        Dict mapping IOC type to count, e.g. {"ip": 120, "domain": 80}.
    """
    results = (
        db.query(models.IOC.type, func.count(models.IOC.id))
        .group_by(models.IOC.type)
        .all()
    )
    return {ioc_type: count for ioc_type, count in results}


def get_ioc_counts_by_score_band(db: Session) -> dict[str, int]:
    """Get IOC counts grouped by score bands.

    Score bands:
        - "low": 0-29
        - "medium": 30-69
        - "high": 70-100

    Args:
        db: Database session.

    Returns:
        Dict mapping band name to count, e.g. {"low": 30, "medium": 150, "high": 65}.
    """
    # Query all scores and bucket them
    low_count = (
        db.query(func.count(models.IOC.id))
        .filter(models.IOC.score >= 0, models.IOC.score <= 29)
        .scalar() or 0
    )
    medium_count = (
        db.query(func.count(models.IOC.id))
        .filter(models.IOC.score >= 30, models.IOC.score <= 69)
        .scalar() or 0
    )
    high_count = (
        db.query(func.count(models.IOC.id))
        .filter(models.IOC.score >= 70, models.IOC.score <= 100)
        .scalar() or 0
    )

    return {
        "low": low_count,
        "medium": medium_count,
        "high": high_count,
    }


def get_top_iocs_by_sources(db: Session, limit: int = 10) -> list[dict[str, Any]]:
    """Get IOCs with the highest number of linked sources.

    Args:
        db: Database session.
        limit: Maximum number of results to return.

    Returns:
        List of dicts with IOC info and sources_count, ordered by sources_count desc.
    """
    # Subquery to count sources per IOC
    source_counts = (
        db.query(
            models.ioc_sources.c.ioc_id,
            func.count(models.ioc_sources.c.source_id).label("sources_count"),
        )
        .group_by(models.ioc_sources.c.ioc_id)
        .subquery()
    )

    # Join with IOC table and order by sources_count
    results = (
        db.query(models.IOC, source_counts.c.sources_count)
        .join(source_counts, models.IOC.id == source_counts.c.ioc_id)
        .order_by(source_counts.c.sources_count.desc())
        .limit(limit)
        .all()
    )

    return [
        {
            "id": ioc.id,
            "type": ioc.type,
            "value": ioc.value,
            "score": ioc.score,
            "sources_count": sources_count,
        }
        for ioc, sources_count in results
    ]


def get_source_counts(db: Session) -> dict[str, int]:
    """Get counts of IOCs per source.

    Args:
        db: Database session.

    Returns:
        Dict mapping source name to IOC count.
    """
    results = (
        db.query(models.Source.name, func.count(models.ioc_sources.c.ioc_id))
        .join(models.ioc_sources, models.Source.id == models.ioc_sources.c.source_id)
        .group_by(models.Source.name)
        .all()
    )
    return {source_name: count for source_name, count in results}


def get_recent_iocs(db: Session, limit: int = 10) -> list[models.IOC]:
    """Get the most recently seen IOCs.

    Args:
        db: Database session.
        limit: Maximum number of results.

    Returns:
        List of IOC objects ordered by last_seen descending.
    """
    return (
        db.query(models.IOC)
        .order_by(models.IOC.last_seen.desc())
        .limit(limit)
        .all()
    )


def get_ioc_timeline(db: Session, days: int = 30) -> dict[str, list[dict[str, Any]]]:
    """Get IOC activity timeline grouped by date.

    Args:
        db: Database session.
        days: Number of days to look back.

    Returns:
        Dict with 'first_seen' and 'last_seen' lists, each containing
        dicts with 'date' and 'count' keys.
    """
    from datetime import datetime, timedelta

    cutoff = datetime.utcnow() - timedelta(days=days)

    # IOCs first seen by date
    first_seen_results = (
        db.query(
            func.date(models.IOC.first_seen).label("date"),
            func.count(models.IOC.id).label("count"),
        )
        .filter(models.IOC.first_seen >= cutoff)
        .group_by(func.date(models.IOC.first_seen))
        .order_by(func.date(models.IOC.first_seen))
        .all()
    )

    # IOCs last seen by date
    last_seen_results = (
        db.query(
            func.date(models.IOC.last_seen).label("date"),
            func.count(models.IOC.id).label("count"),
        )
        .filter(models.IOC.last_seen >= cutoff)
        .group_by(func.date(models.IOC.last_seen))
        .order_by(func.date(models.IOC.last_seen))
        .all()
    )

    return {
        "first_seen": [
            {"date": str(date), "count": count}
            for date, count in first_seen_results
        ],
        "last_seen": [
            {"date": str(date), "count": count}
            for date, count in last_seen_results
        ],
    }


def get_score_distribution(db: Session) -> list[dict[str, Any]]:
    """Get detailed score distribution in 10-point buckets.

    Args:
        db: Database session.

    Returns:
        List of dicts with 'range' and 'count' keys for each 10-point bucket.
    """
    buckets = []
    for start in range(0, 100, 10):
        end = start + 9
        count = (
            db.query(func.count(models.IOC.id))
            .filter(models.IOC.score >= start, models.IOC.score <= end)
            .scalar() or 0
        )
        buckets.append({
            "range": f"{start}-{end}",
            "count": count,
        })
    return buckets

