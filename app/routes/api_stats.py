"""API routes for IOC statistics."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..stats import (
    get_ioc_counts_by_score_band,
    get_ioc_counts_by_type,
    get_source_counts,
    get_top_iocs_by_sources,
    get_total_ioc_count,
)

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get(
    "/summary",
    response_model=dict[str, Any],
    summary="Get IOC statistics summary",
)
async def get_stats_summary(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Get a summary of IOC statistics.

    Returns:
        JSON object with:
        - total_iocs: Total number of IOCs
        - by_type: Counts by IOC type (ip, domain, url, etc.)
        - by_score_band: Counts by score band (low, medium, high)
        - by_source: Counts by source name
        - top_iocs_by_sources: Top 10 IOCs with most source links
    """
    total = get_total_ioc_count(db)
    by_type = get_ioc_counts_by_type(db)
    by_score_band = get_ioc_counts_by_score_band(db)
    by_source = get_source_counts(db)
    top_by_sources = get_top_iocs_by_sources(db, limit=10)

    return {
        "total_iocs": total,
        "by_type": by_type,
        "by_score_band": by_score_band,
        "by_source": by_source,
        "top_iocs_by_sources": top_by_sources,
    }
