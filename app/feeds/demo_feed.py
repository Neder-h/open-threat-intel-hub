"""Demo feed client for testing and development.

This module provides a demo feed client that loads IOC data from a local JSON file.
It serves as an example implementation of BaseFeedClient and can be used to test
the ingestion pipeline without relying on external network resources.

The demo feed reads from data/demo_feed.json by default, which should contain
a JSON array of IOC objects with the following structure:

    [
        {"indicator": "192.168.1.1", "type": "ip", "tags": ["demo", "test"]},
        {"indicator": "evil.com", "type": "domain", "tags": ["malware"]},
        ...
    ]

To use real threat feeds later, create new feed clients that subclass BaseFeedClient
and implement fetch_raw() to call external APIs (e.g., AlienVault OTX, AbuseIPDB,
URLhaus, etc.).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .base import BaseFeedClient


class DemoFeedClient(BaseFeedClient):
    """Demo feed client that loads IOCs from a local JSON file.

    This is intended for testing and demonstration purposes. Replace with
    real feed clients (HTTP-based) for production use.

    Attributes:
        name: "demo_feed"
        url: Path to the local JSON file.
        file_path: Path object pointing to the JSON data file.
    """

    name: str = "demo_feed"
    url: str = "file://data/demo_feed.json"

    def __init__(self, file_path: str | Path | None = None):
        """Initialize the demo feed client.

        Args:
            file_path: Optional path to the JSON file. Defaults to data/demo_feed.json
                       relative to the project root.
        """
        if file_path is None:
            # Default to data/demo_feed.json relative to project root
            self.file_path = Path("data/demo_feed.json")
        else:
            self.file_path = Path(file_path)

    def fetch_raw(self) -> list[dict[str, Any]]:
        """Load raw IOC data from the local JSON file.

        Returns:
            A list of raw IOC dicts as stored in the JSON file.

        Raises:
            FileNotFoundError: If the JSON file does not exist.
            json.JSONDecodeError: If the file contains invalid JSON.
        """
        with open(self.file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, list):
            raise ValueError(f"Expected JSON array in {self.file_path}, got {type(data).__name__}")

        return data

    def parse_iocs(self, raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse raw JSON items into normalized IOC dictionaries.

        Expected raw item format:
            {
                "indicator": "198.51.100.42",
                "type": "ip",
                "tags": ["demo", "c2"],  // optional
                "description": "Demo C2 server"  // optional, stored in meta
            }

        Args:
            raw_items: List of raw dicts from fetch_raw().

        Returns:
            List of normalized IOC dicts with keys: type, value, tags, meta.
        """
        parsed = []

        for item in raw_items:
            # Skip items missing required fields
            indicator = item.get("indicator")
            ioc_type = item.get("type")

            if not indicator or not ioc_type:
                continue

            # Build normalized IOC dict
            ioc_dict: dict[str, Any] = {
                "type": str(ioc_type).lower().strip(),
                "value": str(indicator).strip(),
            }

            # Optional tags
            tags = item.get("tags")
            if tags and isinstance(tags, list):
                ioc_dict["tags"] = [str(t).strip() for t in tags if t]

            # Optional metadata (store extra fields)
            meta: dict[str, Any] = {}
            if item.get("description"):
                meta["description"] = item["description"]
            if item.get("source_reason"):
                meta["source_reason"] = item["source_reason"]
            if item.get("confidence"):
                meta["confidence"] = item["confidence"]

            # Always mark as demo source
            meta["source_feed"] = self.name

            if meta:
                ioc_dict["meta"] = meta

            parsed.append(ioc_dict)

        return parsed
