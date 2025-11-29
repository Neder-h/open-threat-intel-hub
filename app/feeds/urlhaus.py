"""URLhaus feed client - Malicious URLs from abuse.ch.

URLhaus is a project from abuse.ch that collects and shares malicious URLs
used for malware distribution. This feed provides real-time threat intelligence
about URLs hosting malware, phishing pages, and other malicious content.

Feed URL: https://urlhaus.abuse.ch/downloads/csv_recent/
Documentation: https://urlhaus.abuse.ch/api/

The feed is free to use and updated frequently.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Any

import httpx

from .base import BaseFeedClient


class URLhausFeedClient(BaseFeedClient):
    """Feed client for URLhaus malicious URL database.

    Fetches recently added malicious URLs from the URLhaus CSV feed.
    Each entry includes the URL, threat type, and tags.
    """

    name: str = "urlhaus"
    url: str = "https://urlhaus.abuse.ch/downloads/csv_recent/"

    def __init__(self, timeout: int = 30):
        """Initialize the URLhaus feed client.

        Args:
            timeout: HTTP request timeout in seconds.
        """
        self.timeout = timeout

    def fetch_raw(self) -> list[dict[str, Any]]:
        """Fetch the recent URLs CSV from URLhaus.

        Returns:
            List of raw URL entries as dicts.

        Raises:
            httpx.HTTPError: If the HTTP request fails.
        """
        response = httpx.get(self.url, timeout=self.timeout, follow_redirects=True)
        response.raise_for_status()

        raw_items = []
        content = response.text

        # URLhaus CSV has comment lines starting with #
        # The header row is in a comment: # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
        # Data rows don't have a header, so we need to provide column names manually
        lines = [line for line in content.strip().split("\n") if not line.startswith("#")]

        if not lines:
            return []

        # Define fieldnames matching the CSV format
        fieldnames = [
            "id", "dateadded", "url", "url_status", "last_online",
            "threat", "tags", "urlhaus_link", "reporter"
        ]

        reader = csv.DictReader(io.StringIO("\n".join(lines)), fieldnames=fieldnames)

        for row in reader:
            raw_items.append(row)

        return raw_items

    def parse_iocs(self, raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse URLhaus CSV rows into normalized IOC dicts.

        Args:
            raw_items: List of CSV row dicts from fetch_raw().

        Returns:
            List of normalized IOC dicts with type, value, tags, meta.
        """
        parsed = []

        for item in raw_items:
            url = item.get("url", "").strip()
            if not url:
                continue

            # Skip if URL is offline for too long (optional filtering)
            url_status = item.get("url_status", "")

            # Build tags from threat type and URLhaus tags
            tags = ["urlhaus"]
            threat = item.get("threat", "").strip()
            if threat:
                tags.append(threat)

            urlhaus_tags = item.get("tags", "")
            if urlhaus_tags:
                for tag in urlhaus_tags.split(","):
                    tag = tag.strip()
                    if tag and tag not in tags:
                        tags.append(tag)

            # Build metadata
            meta: dict[str, Any] = {
                "source_feed": self.name,
                "url_status": url_status,
            }
            if item.get("dateadded"):
                meta["date_added"] = item["dateadded"]
            if item.get("reporter"):
                meta["reporter"] = item["reporter"]
            if item.get("urlhaus_link"):
                meta["urlhaus_link"] = item["urlhaus_link"]

            parsed.append({
                "type": "url",
                "value": url,
                "tags": tags,
                "meta": meta,
            })

        return parsed
