#!/usr/bin/env python3
"""Demo seed script for Open Threat Intelligence Hub.

This script initializes the database and seeds it with demo IOC data
by running the feed collector with the demo feed.

Usage:
    python cli_seed_demo.py

After running this script, start the web app with:
    uvicorn app.main:app --reload

Then visit http://localhost:8000 to explore the seeded IOCs.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Ensure project root is in path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))


def main() -> None:
    """Initialize database and seed with demo IOCs."""
    print("=" * 60)
    print("🛡️  Open Threat Intelligence Hub - Demo Seeder")
    print("=" * 60)
    print()

    # Step 1: Initialize database
    print("📦 Initializing database...")
    from app.db import Base, engine
    Base.metadata.create_all(bind=engine)
    print("   ✓ Database tables created (data/db.sqlite3)")
    print()

    # Step 2: Check if demo feed file exists
    demo_feed_path = project_root / "data" / "demo_feed.json"
    if not demo_feed_path.exists():
        print(f"❌ Error: Demo feed file not found at {demo_feed_path}")
        print("   Please ensure data/demo_feed.json exists.")
        sys.exit(1)

    # Step 3: Run the collector to ingest demo feed
    print("🔄 Ingesting IOCs from demo feed...")
    print()

    from collector.run_collector import run_collector
    run_collector()

    print()
    print("=" * 60)
    print("✅ Demo seeding complete!")
    print()
    print("Next steps:")
    print("  1. Start the web app:")
    print("     uvicorn app.main:app --reload")
    print()
    print("  2. Open in your browser:")
    print("     • Search UI:  http://localhost:8000/")
    print("     • Statistics: http://localhost:8000/stats")
    print("     • API Docs:   http://localhost:8000/docs")
    print()
    print("  3. Try the API:")
    print("     curl http://localhost:8000/api/iocs")
    print("     curl http://localhost:8000/api/stats/summary")
    print("=" * 60)


if __name__ == "__main__":
    main()
