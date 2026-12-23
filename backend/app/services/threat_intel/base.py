"""Provider-independent interface for passive threat intelligence lookups."""

from typing import Protocol

from app.services.ioc_extractor import IOC
from app.services.threat_intel.schemas import IOCEnrichment


class ThreatIntelProvider(Protocol):
    """Protocol implemented by all passive threat intelligence providers."""

    name: str

    def lookup_ioc(self, ioc: IOC) -> IOCEnrichment:
        """Look up a validated IOC and return a normalized IOCEnrichment."""
        ...
