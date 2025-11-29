"""API routes for IOC operations."""
from __future__ import annotations

import csv
import io
import json
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from .. import schemas
from ..db import get_db
from ..repository import create_ioc, get_ioc_by_id, ingest_ioc_from_feed, list_iocs

router = APIRouter(prefix="/iocs", tags=["iocs"])


@router.post(
    "/",
    response_model=schemas.IOCRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create or update an IOC",
)
async def create_ioc_endpoint(
    ioc_in: schemas.IOCCreate,
    db: Session = Depends(get_db),
):
    """Create a new IOC or refresh an existing one (normalizes by default)."""
    ioc = create_ioc(db, ioc_in)
    return ioc


@router.get(
    "/",
    response_model=List[schemas.IOCRead],
    summary="List IOCs with optional filters",
)
async def list_iocs_endpoint(
    type: Optional[str] = Query(None, description="Filter by IOC type (ip, domain, url, sha256, etc.)"),
    min_score: Optional[int] = Query(
        None, ge=0, le=100, description="Return IOCs with score >= this value"
    ),
    value_contains: Optional[str] = Query(
        None, description="Case-insensitive substring filter on IOC value"
    ),
    limit: int = Query(50, gt=0, le=500, description="Maximum number of results (default 50, max 500)"),
    db: Session = Depends(get_db),
):
    """List IOCs with optional filters for type, score, and value substring."""
    iocs = list_iocs(db, ioc_type=type, min_score=min_score, value_contains=value_contains, limit=limit)
    return iocs


@router.get(
    "/export",
    summary="Export IOCs in JSON or CSV format",
)
async def export_iocs(
    type: Optional[str] = Query(None, description="Filter by IOC type"),
    min_score: Optional[int] = Query(None, ge=0, le=100, description="Minimum score filter"),
    format: str = Query("json", description="Export format: 'json' or 'csv'"),
    db: Session = Depends(get_db),
):
    """Export IOCs with optional filters.

    Args:
        type: Filter by IOC type (ip, domain, url, sha256, etc.)
        min_score: Return only IOCs with score >= this value
        format: Output format - 'json' (default) or 'csv'

    Returns:
        JSON array or CSV file with IOC data.
    """
    # Fetch IOCs with filters (use higher limit for export)
    iocs = list_iocs(db, ioc_type=type, min_score=min_score, limit=10000)

    if format.lower() == "csv":
        # Generate CSV
        output = io.StringIO()
        writer = csv.writer(output)

        # Header row
        writer.writerow(["id", "type", "value", "score", "first_seen", "last_seen", "tags"])

        # Data rows
        for ioc in iocs:
            writer.writerow([
                ioc.id,
                ioc.type,
                ioc.value,
                ioc.score,
                ioc.first_seen.isoformat() if ioc.first_seen else "",
                ioc.last_seen.isoformat() if ioc.last_seen else "",
                ioc.tags or "",
            ])

        csv_content = output.getvalue()
        output.close()

        return Response(
            content=csv_content,
            media_type="text/csv",
            headers={
                "Content-Disposition": "attachment; filename=iocs_export.csv"
            },
        )

    # Default: JSON format
    # Convert to list of dicts for JSON response
    ioc_list = [
        {
            "id": ioc.id,
            "type": ioc.type,
            "value": ioc.value,
            "score": ioc.score,
            "first_seen": ioc.first_seen.isoformat() if ioc.first_seen else None,
            "last_seen": ioc.last_seen.isoformat() if ioc.last_seen else None,
            "tags": ioc.tags.split(",") if ioc.tags else [],
        }
        for ioc in iocs
    ]

    return Response(
        content=json.dumps(ioc_list, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": "attachment; filename=iocs_export.json"
        },
    )


@router.get(
    "/{ioc_id}",
    response_model=schemas.IOCRead,
    summary="Retrieve a single IOC",
)
async def read_ioc(ioc_id: int, db: Session = Depends(get_db)):
    """Get a single IOC by its ID."""
    ioc = get_ioc_by_id(db, ioc_id)
    if not ioc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found")
    return ioc


@router.post(
    "/upload",
    summary="Bulk upload IOCs from CSV or JSON file",
)
async def bulk_upload_iocs(
    file: UploadFile = File(..., description="CSV or JSON file containing IOCs"),
    source_name: str = Query("manual_upload", description="Source name for uploaded IOCs"),
    db: Session = Depends(get_db),
):
    """Bulk import IOCs from an uploaded file.

    Supported formats:
    - **CSV**: Must have columns: type, value. Optional: tags, score
    - **JSON**: Array of objects with type, value. Optional: tags, score, meta

    Example CSV:
    ```
    type,value,tags
    ip,192.168.1.1,"malware,c2"
    domain,evil.com,"phishing"
    ```

    Example JSON:
    ```json
    [
        {"type": "ip", "value": "192.168.1.1", "tags": ["malware", "c2"]},
        {"type": "domain", "value": "evil.com", "tags": ["phishing"]}
    ]
    ```

    Returns:
        Summary of imported IOCs (new, updated, errors).
    """
    content = await file.read()
    filename = file.filename or "upload"

    results: dict[str, Any] = {
        "filename": filename,
        "source": source_name,
        "total": 0,
        "new": 0,
        "updated": 0,
        "errors": 0,
        "error_details": [],
    }

    ioc_items: list[dict[str, Any]] = []

    try:
        # Determine format by extension or content
        if filename.lower().endswith(".json"):
            # Parse JSON
            data = json.loads(content.decode("utf-8"))
            if isinstance(data, list):
                ioc_items = data
            else:
                raise ValueError("JSON must be an array of IOC objects")

        elif filename.lower().endswith(".csv") or b"," in content[:1000]:
            # Parse CSV
            text = content.decode("utf-8")
            reader = csv.DictReader(io.StringIO(text))
            for row in reader:
                ioc_item: dict[str, Any] = {
                    "type": row.get("type", "").strip(),
                    "value": row.get("value", "").strip(),
                }
                if row.get("tags"):
                    # Tags can be comma-separated in CSV
                    ioc_item["tags"] = [t.strip() for t in row["tags"].split(",") if t.strip()]
                if row.get("score"):
                    try:
                        ioc_item["score"] = int(row["score"])
                    except ValueError:
                        pass
                ioc_items.append(ioc_item)
        else:
            raise ValueError("Unsupported file format. Use .csv or .json")

    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse file: {str(e)}"
        )

    # Process each IOC
    results["total"] = len(ioc_items)

    for idx, item in enumerate(ioc_items):
        try:
            ioc_type = item.get("type", "").strip().lower()
            ioc_value = item.get("value", "").strip()

            if not ioc_type or not ioc_value:
                results["errors"] += 1
                results["error_details"].append(f"Row {idx + 1}: Missing type or value")
                continue

            # Build tags list
            tags = item.get("tags", [])
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]

            # Build IOC dict for ingestion
            ioc_dict = {
                "type": ioc_type,
                "value": ioc_value,
                "tags": tags,
                "meta": item.get("meta", {}),
            }

            # Use the feed ingestion function (handles normalization and scoring)
            ioc, created = ingest_ioc_from_feed(db, ioc_dict, source_name=source_name)

            if created:
                results["new"] += 1
            else:
                results["updated"] += 1

        except Exception as e:
            results["errors"] += 1
            results["error_details"].append(f"Row {idx + 1}: {str(e)}")

    # Limit error details to first 20
    if len(results["error_details"]) > 20:
        results["error_details"] = results["error_details"][:20] + [
            f"... and {len(results['error_details']) - 20} more errors"
        ]

    return results
