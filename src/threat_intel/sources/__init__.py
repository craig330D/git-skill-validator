"""Threat intelligence source collectors."""

from abc import ABC, abstractmethod
from datetime import datetime

from .. import RawThreat


class ThreatSource(ABC):
    """Base interface for all threat intelligence sources."""

    @abstractmethod
    def fetch_since(self, last_fetch: datetime) -> list[RawThreat]:
        """Fetch new threats since last successful fetch."""
        raise NotImplementedError

    @abstractmethod
    def source_name(self) -> str:
        """Unique identifier for this source."""
        raise NotImplementedError
