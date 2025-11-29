"""FeodoTracker feed client - Botnet C2 IPs from abuse.ch.

FeodoTracker is a project from abuse.ch that tracks botnet Command & Control (C2)
servers associated with malware families like Dridex, Emotet, TrickBot, QakBot, etc.

Feed URL: https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json
Documentation: https://feodotracker.abuse.ch/blocklist/

The feed is free to use and updated frequently.
"""
from __future__ import annotations

from typing import Any

import httpx

from .base import BaseFeedClient


class FeodoTrackerFeedClient(BaseFeedClient):
    """Feed client for FeodoTracker botnet C2 IP blocklist.

    Fetches the IP blocklist containing active botnet C2 servers.
    Includes IPs associated with malware families like Emotet, Dridex, TrickBot, etc.
    """

    name: str = "feodotracker"
    url: str = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

    def __init__(self, timeout: int = 30):
        """Initialize the FeodoTracker feed client.

        Args:
            timeout: HTTP request timeout in seconds.
        """
        self.timeout = timeout

    def fetch_raw(self) -> list[dict[str, Any]]:
        """Fetch the recommended IP blocklist JSON from FeodoTracker.

        Returns:
            List of raw IP entries as dicts.

        Raises:
            httpx.HTTPError: If the HTTP request fails.
        """
        response = httpx.get(self.url, timeout=self.timeout, follow_redirects=True)
        response.raise_for_status()

        data = response.json()

        # The JSON structure has metadata and an array of IPs
        # Structure: { "query_status": "ok", "data": [ ... ] }
        if isinstance(data, dict) and "data" in data:
            return data["data"]
        elif isinstance(data, list):
            return data

        return []

    def parse_iocs(self, raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse FeodoTracker JSON entries into normalized IOC dicts.

        Args:
            raw_items: List of IP entry dicts from fetch_raw().

        Returns:
            List of normalized IOC dicts with type, value, tags, meta.
        """
        parsed = []

        for item in raw_items:
            ip_address = item.get("ip_address", "").strip()
            if not ip_address:
                continue

            # Build tags from malware family and status
            tags = ["feodotracker", "c2", "botnet"]
            malware = item.get("malware", "").strip()
            if malware:
                tags.append(malware.lower())

            # Build metadata
            meta: dict[str, Any] = {
                "source_feed": self.name,
            }
            if item.get("port"):
                meta["port"] = item["port"]
            if item.get("status"):
                meta["status"] = item["status"]
            if item.get("hostname"):
                meta["hostname"] = item["hostname"]
            if item.get("as_number"):
                meta["as_number"] = item["as_number"]
            if item.get("as_name"):
                meta["as_name"] = item["as_name"]
            if item.get("country"):
                meta["country"] = item["country"]
            if item.get("first_seen"):
                meta["first_seen"] = item["first_seen"]
            if item.get("last_online"):
                meta["last_online"] = item["last_online"]

            parsed.append({
                "type": "ip",
                "value": ip_address,
                "tags": tags,
                "meta": meta,
            })

        return parsed
