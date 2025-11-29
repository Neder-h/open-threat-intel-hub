"""Feed collector CLI entrypoint.

This script fetches IOCs from configured threat intelligence feeds and
ingests them into the database. It can be run manually or scheduled via cron.

Usage:
    python -m collector.run_collector

The collector will:
1. Initialize the database connection.
2. Instantiate configured feed clients (currently just DemoFeedClient).
3. For each feed:
   - Fetch and parse IOCs using the feed client.
   - Ingest each IOC into the database (create or update).
   - Print a summary of new vs. updated IOCs.

To add new feeds:
1. Create a new feed client in app/feeds/ that subclasses BaseFeedClient.
2. Add the client to the FEED_CLIENTS list below.
"""
from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

# Ensure the project root is in the path for imports
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from app.db import Base, SessionLocal, engine
from app.feeds.base import BaseFeedClient
from app.feeds.demo_feed import DemoFeedClient
from app.feeds.feodotracker import FeodoTrackerFeedClient
from app.feeds.urlhaus import URLhausFeedClient
from app.repository import ingest_ioc_from_feed


# ---------------------------------------------------------------------------
# Feed configuration
# ---------------------------------------------------------------------------

# List of feed clients to run. Add new feed clients here as they are created.
FEED_CLIENTS: list[BaseFeedClient] = [
    DemoFeedClient(),
    URLhausFeedClient(),       # Malicious URLs from abuse.ch
    FeodoTrackerFeedClient(),  # Botnet C2 IPs from abuse.ch
    # Add more feed clients here, e.g.:
    # AlienVaultOTXClient(api_key="..."),
    # AbuseIPDBClient(api_key="..."),
]


def run_collector() -> None:
    """Run the feed collector to ingest IOCs from all configured feeds."""
    print("=" * 60)
    print(f"Open Threat Intelligence Hub - Feed Collector")
    print(f"Started at: {datetime.utcnow().isoformat()} UTC")
    print("=" * 60)
    print()

    # Ensure tables exist
    Base.metadata.create_all(bind=engine)

    # Process each feed
    total_new = 0
    total_updated = 0
    total_errors = 0

    for feed_client in FEED_CLIENTS:
        print(f"[{feed_client.name}] Fetching IOCs from: {feed_client.url}")

        try:
            iocs = feed_client.fetch_iocs()
            print(f"[{feed_client.name}] Retrieved {len(iocs)} IOC(s) from feed")
        except FileNotFoundError as e:
            print(f"[{feed_client.name}] ERROR: Feed data file not found: {e}")
            total_errors += 1
            continue
        except Exception as e:
            print(f"[{feed_client.name}] ERROR: Failed to fetch feed: {e}")
            total_errors += 1
            continue

        # Ingest each IOC
        feed_new = 0
        feed_updated = 0
        feed_errors = 0

        db = SessionLocal()
        try:
            for ioc_data in iocs:
                try:
                    ioc, is_new = ingest_ioc_from_feed(
                        db,
                        ioc_data,
                        source_name=feed_client.name,
                        source_url=feed_client.url,
                    )
                    if is_new:
                        feed_new += 1
                    else:
                        feed_updated += 1
                except ValueError as e:
                    print(f"[{feed_client.name}] WARN: Skipping invalid IOC: {e}")
                    feed_errors += 1
                except Exception as e:
                    print(f"[{feed_client.name}] ERROR: Failed to ingest IOC: {e}")
                    feed_errors += 1
        finally:
            db.close()

        # Print feed summary
        print(
            f"[{feed_client.name}] Processed {len(iocs)} items: "
            f"{feed_new} new, {feed_updated} updated, {feed_errors} errors"
        )
        print()

        total_new += feed_new
        total_updated += feed_updated
        total_errors += feed_errors

    # Print overall summary
    print("=" * 60)
    print("Collection complete!")
    print(f"  Total new IOCs:     {total_new}")
    print(f"  Total updated IOCs: {total_updated}")
    print(f"  Total errors:       {total_errors}")
    print(f"Finished at: {datetime.utcnow().isoformat()} UTC")
    print("=" * 60)


if __name__ == "__main__":
    run_collector()
