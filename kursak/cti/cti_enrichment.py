"""Offline-by-default CTI enrichment orchestrator.

The first public release intentionally performs no file uploads. Providers only
query hash/IOC reputation when enabled and configured.
"""

from __future__ import annotations

from kursak.config import load_settings
from kursak.models.schemas import CTIEnrichmentResult, HashResult, IOCResult


class CTIEnricher:
    def __init__(self) -> None:
        self.settings = load_settings()

    def enrich(
        self, hashes: HashResult, iocs: IOCResult | None = None
    ) -> list[CTIEnrichmentResult]:
        if not self.settings.enable_external_enrichment:
            return []
        # Provider implementations can be added later. Returning cleanly keeps
        # the pipeline runnable without network/API keys.
        return []
