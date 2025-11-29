"""UI routes for HTML pages (search, IOC detail, and stats)."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from ..db import get_db
from ..repository import get_ioc_by_id, list_iocs
from ..stats import (
    get_ioc_counts_by_score_band,
    get_ioc_counts_by_type,
    get_ioc_timeline,
    get_score_distribution,
    get_source_counts,
    get_top_iocs_by_sources,
    get_total_ioc_count,
)

router = APIRouter(tags=["ui"])

# Templates directory relative to app package
templates = Jinja2Templates(directory="app/templates")


@router.get("/", response_class=HTMLResponse, summary="Search page")
async def search_page(
    request: Request,
    q: Optional[str] = Query(None, description="Free-text search on IOC value"),
    type: Optional[str] = Query(None, description="IOC type filter (ip, domain, url, sha256, etc.)"),
    min_score: Optional[str] = Query(None, description="Minimum score filter"),
    db: Session = Depends(get_db),
):
    """Render the home/search page with optional filters.

    Query params:
        q: substring filter applied to IOC value (value_contains).
        type: filter by IOC type, or empty/any for no filter.
        min_score: minimum score threshold.
    """
    # Treat empty string or "any" as no type filter
    ioc_type = type if type and type.lower() != "any" else None

    # Parse min_score from string, treating empty string as None
    min_score_int: Optional[int] = None
    if min_score and min_score.strip():
        try:
            min_score_int = int(min_score)
        except ValueError:
            pass

    iocs = list_iocs(
        db,
        ioc_type=ioc_type,
        min_score=min_score_int,
        value_contains=q if q else None,
        limit=100,
    )

    return templates.TemplateResponse(
        "search.html",
        {
            "request": request,
            "q": q or "",
            "type": type or "",
            "min_score": min_score if min_score else "",
            "iocs": iocs,
        },
    )


@router.get("/iocs/{ioc_id}", response_class=HTMLResponse, summary="IOC detail page")
async def ioc_detail_page(
    request: Request,
    ioc_id: int,
    db: Session = Depends(get_db),
):
    """Render the IOC detail page for a single IOC."""
    ioc = get_ioc_by_id(db, ioc_id)
    if not ioc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found")

    # Split tags for display (stored as comma-separated string)
    tags_list = [tag.strip() for tag in (ioc.tags or "").split(",") if tag.strip()]

    return templates.TemplateResponse(
        "ioc_detail.html",
        {
            "request": request,
            "ioc": ioc,
            "tags_list": tags_list,
        },
    )


@router.get("/stats", response_class=HTMLResponse, summary="Statistics page")
async def stats_page(
    request: Request,
    db: Session = Depends(get_db),
):
    """Render the statistics page with IOC analytics."""
    total_iocs = get_total_ioc_count(db)
    by_type = get_ioc_counts_by_type(db)
    by_score_band = get_ioc_counts_by_score_band(db)
    by_source = get_source_counts(db)
    top_by_sources = get_top_iocs_by_sources(db, limit=10)
    timeline = get_ioc_timeline(db, days=30)
    score_distribution = get_score_distribution(db)

    return templates.TemplateResponse(
        "stats.html",
        {
            "request": request,
            "total_iocs": total_iocs,
            "by_type": by_type,
            "by_score_band": by_score_band,
            "by_source": by_source,
            "top_by_sources": top_by_sources,
            "timeline": timeline,
            "score_distribution": score_distribution,
        },
    )


@router.get("/upload", response_class=HTMLResponse, summary="Bulk upload page")
async def upload_page(request: Request):
    """Render the bulk IOC upload page."""
    return templates.TemplateResponse(
        "upload.html",
        {"request": request},
    )
