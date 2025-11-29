"""Base class for threat intelligence feed clients.

This module defines the abstract interface that all feed clients must implement.
Feed clients are responsible for fetching raw data from external sources and
parsing them into a normalized IOC format for ingestion into the database.

To create a new feed client:
1. Subclass BaseFeedClient
2. Implement fetch_raw() to retrieve data from the external source
3. Implement parse_iocs() to convert raw data into normalized IOC dicts

Example:
    class MyFeedClient(BaseFeedClient):
        name = "my_feed"
        url = "https://example.com/feed"

        def fetch_raw(self) -> list[dict]:
            response = httpx.get(self.url)
            return response.json()

        def parse_iocs(self, raw_items: list[dict]) -> list[dict]:
            return [
                {"type": item["ioc_type"], "value": item["indicator"]}
                for item in raw_items
            ]
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseFeedClient(ABC):
    """Abstract base class for threat intelligence feed clients.

    Attributes:
        name: Short identifier for the feed (e.g., "alienvault_otx").
        url: Feed URL or description of the data source.
    """

    name: str = "base_feed"
    url: str = ""

    @abstractmethod
    def fetch_raw(self) -> list[dict[str, Any]]:
        """Fetch raw data from the external feed source.

        Returns:
            A list of raw items (dicts) as retrieved from the source.
            The structure depends on the specific feed format.

        Raises:
            Exception: If the fetch operation fails (network error, auth, etc.).
        """
        pass

    @abstractmethod
    def parse_iocs(self, raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse raw feed items into normalized IOC dictionaries.

        Args:
            raw_items: List of raw items from fetch_raw().

        Returns:
            A list of normalized IOC dicts, each containing at minimum:
                - type (str): IOC type ("ip", "domain", "url", "sha256", etc.)
                - value (str): The IOC indicator value
            Optional fields:
                - tags (list[str]): Tags to apply to the IOC
                - meta (dict): Additional metadata from the source
        """
        pass

    def fetch_iocs(self) -> list[dict[str, Any]]:
        """Convenience method to fetch and parse IOCs in one call.

        Returns:
            A list of normalized IOC dicts ready for ingestion.
        """
        raw_items = self.fetch_raw()
        return self.parse_iocs(raw_items)
