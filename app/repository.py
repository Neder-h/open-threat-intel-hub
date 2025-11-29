"""Data access helpers for IOC operations."""
from __future__ import annotations

from datetime import datetime
from typing import Any, List, Optional, Tuple

from sqlalchemy.orm import Session

from . import models, schemas
from .scoring import compute_ioc_score, normalize_ioc_value


def _serialize_tags(tags: Optional[List[str]]) -> Optional[str]:
    if not tags:
        return None
    cleaned = sorted({tag.strip() for tag in tags if tag.strip()})
    return ",".join(cleaned) if cleaned else None


def _merge_tags(existing_tags: Optional[str], new_tags: Optional[List[str]]) -> Optional[str]:
    if not existing_tags:
        return _serialize_tags(new_tags)
    existing_set = {tag for tag in existing_tags.split(",") if tag}
    for tag in new_tags or []:
        cleaned = tag.strip()
        if cleaned:
            existing_set.add(cleaned)
    merged = sorted(existing_set)
    return ",".join(merged) if merged else None


def create_ioc(db: Session, ioc_in: schemas.IOCCreate) -> models.IOC:
    """Create or update an IOC after normalization and scoring."""
    normalized_value = normalize_ioc_value(ioc_in.type, ioc_in.value)
    now = datetime.utcnow()

    existing = (
        db.query(models.IOC)
        .filter(models.IOC.type == ioc_in.type.lower(), models.IOC.value == normalized_value)
        .first()
    )

    if existing:
        existing.last_seen = now
        existing.updated_at = now
        existing.tags = _merge_tags(existing.tags, ioc_in.tags)
        existing.score = compute_ioc_score(
            existing.type, first_seen=existing.first_seen, last_seen=existing.last_seen
        )
        db.add(existing)
        db.commit()
        db.refresh(existing)
        return existing

    computed_score = (
        ioc_in.score
        if ioc_in.score is not None
        else compute_ioc_score(ioc_in.type, first_seen=now, last_seen=now)
    )

    db_ioc = models.IOC(
        type=ioc_in.type.lower(),
        value=normalized_value,
        score=computed_score,
        first_seen=now,
        last_seen=now,
        tags=_serialize_tags(ioc_in.tags),
        created_at=now,
        updated_at=now,
    )
    db.add(db_ioc)
    db.commit()
    db.refresh(db_ioc)
    return db_ioc


def get_ioc_by_id(db: Session, ioc_id: int) -> Optional[models.IOC]:
    return db.query(models.IOC).filter(models.IOC.id == ioc_id).first()


def get_ioc_by_value(db: Session, ioc_type: str, value: str) -> Optional[models.IOC]:
    normalized_value = normalize_ioc_value(ioc_type, value)
    return (
        db.query(models.IOC)
        .filter(models.IOC.type == ioc_type.lower(), models.IOC.value == normalized_value)
        .first()
    )


def list_iocs(
    db: Session,
    *,
    ioc_type: Optional[str] = None,
    min_score: Optional[int] = None,
    value_contains: Optional[str] = None,
    limit: int = 50,
) -> List[models.IOC]:
    """List IOCs with optional filters.

    Args:
        db: Database session.
        ioc_type: Filter by IOC type (ip, domain, url, sha256, etc.).
        min_score: Return only IOCs with score >= this value.
        value_contains: Case-insensitive substring filter on IOC value.
        limit: Maximum number of results (default 50, capped at 500).
    """
    query = db.query(models.IOC)
    if ioc_type:
        query = query.filter(models.IOC.type == ioc_type.lower())
    if min_score is not None:
        query = query.filter(models.IOC.score >= min_score)
    if value_contains:
        # Case-insensitive substring search using SQLite's LIKE
        query = query.filter(models.IOC.value.ilike(f"%{value_contains}%"))
    # Cap limit at 500 for safety
    safe_limit = min(limit, 500)
    return query.order_by(models.IOC.last_seen.desc()).limit(safe_limit).all()


# ---------------------------------------------------------------------------
# Source management
# ---------------------------------------------------------------------------


def get_or_create_source(
    db: Session,
    name: str,
    url: Optional[str] = None,
    reliability: int = 50,
) -> Tuple[models.Source, bool]:
    """Get an existing Source by name or create a new one.

    Args:
        db: Database session.
        name: Unique name for the source (e.g., "demo_feed").
        url: Optional URL or description of the source.
        reliability: Reliability score 0-100 (default 50).

    Returns:
        Tuple of (Source object, created: bool).
    """
    source = db.query(models.Source).filter(models.Source.name == name).first()
    if source:
        return source, False

    source = models.Source(
        name=name,
        url=url,
        reliability=reliability,
        created_at=datetime.utcnow(),
    )
    db.add(source)
    db.commit()
    db.refresh(source)
    return source, True


def link_ioc_to_source(db: Session, ioc: models.IOC, source: models.Source) -> None:
    """Ensure an IOC is linked to a Source in the many-to-many table.

    Args:
        db: Database session.
        ioc: The IOC to link.
        source: The Source to link.
    """
    if source not in ioc.sources:
        ioc.sources.append(source)
        db.add(ioc)
        db.commit()


# ---------------------------------------------------------------------------
# Feed ingestion
# ---------------------------------------------------------------------------


def ingest_ioc_from_feed(
    db: Session,
    ioc_data: dict[str, Any],
    source_name: str,
    source_url: Optional[str] = None,
) -> Tuple[models.IOC, bool]:
    """Ingest an IOC from a feed, creating or updating as needed.

    This function:
    1. Normalizes the IOC value.
    2. Finds or creates the Source row for the feed.
    3. Finds an existing IOC by (type, normalized value) or creates a new one.
    4. Updates first_seen/last_seen timestamps appropriately.
    5. Merges tags from the feed data.
    6. Recomputes the score based on linked sources count.
    7. Ensures the IOC-Source link exists in the many-to-many table.

    Args:
        db: Database session.
        ioc_data: Dict with keys: type, value, optional tags (list), optional meta (dict).
        source_name: Name of the feed source (e.g., "demo_feed").
        source_url: Optional URL for the source.

    Returns:
        Tuple of (IOC object, is_new: bool).
    """
    ioc_type = str(ioc_data.get("type", "")).lower().strip()
    ioc_value = str(ioc_data.get("value", "")).strip()
    tags = ioc_data.get("tags", [])

    if not ioc_type or not ioc_value:
        raise ValueError("IOC data must contain 'type' and 'value' fields")

    normalized_value = normalize_ioc_value(ioc_type, ioc_value)
    now = datetime.utcnow()

    # Get or create the source
    source, _ = get_or_create_source(db, source_name, source_url)

    # Check for existing IOC
    existing = (
        db.query(models.IOC)
        .filter(models.IOC.type == ioc_type, models.IOC.value == normalized_value)
        .first()
    )

    if existing:
        # Update existing IOC
        existing.last_seen = now
        existing.updated_at = now
        existing.tags = _merge_tags(existing.tags, tags)

        # Link to source if not already linked
        link_ioc_to_source(db, existing, source)

        # Recompute score with updated sources count
        sources_count = len(existing.sources)
        existing.score = compute_ioc_score(
            existing.type,
            sources_count=sources_count,
            first_seen=existing.first_seen,
            last_seen=existing.last_seen,
        )
        db.add(existing)
        db.commit()
        db.refresh(existing)
        return existing, False

    # Create new IOC
    new_ioc = models.IOC(
        type=ioc_type,
        value=normalized_value,
        score=0,  # Will be computed after linking source
        first_seen=now,
        last_seen=now,
        tags=_serialize_tags(tags),
        created_at=now,
        updated_at=now,
    )
    db.add(new_ioc)
    db.commit()
    db.refresh(new_ioc)

    # Link to source
    link_ioc_to_source(db, new_ioc, source)

    # Compute score with source count
    sources_count = len(new_ioc.sources)
    new_ioc.score = compute_ioc_score(
        new_ioc.type,
        sources_count=sources_count,
        first_seen=new_ioc.first_seen,
        last_seen=new_ioc.last_seen,
    )
    db.add(new_ioc)
    db.commit()
    db.refresh(new_ioc)

    return new_ioc, True
