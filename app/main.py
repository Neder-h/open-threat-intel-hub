"""FastAPI application entrypoint for Open Threat Intelligence Hub."""
from __future__ import annotations

from fastapi import FastAPI

from .db import Base, engine
from .routes import api_iocs, api_stats, ui

# Create all tables on startup (for development; use migrations in production)
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Open Threat Intelligence Hub", version="0.1.0")

# API routes under /api prefix
app.include_router(api_iocs.router, prefix="/api")
app.include_router(api_stats.router, prefix="/api")

# UI routes (HTML pages) at root level
app.include_router(ui.router)


@app.get("/health")
async def healthcheck() -> dict[str, str]:
    """Simple healthcheck endpoint for monitoring."""
    return {"status": "ok"}
