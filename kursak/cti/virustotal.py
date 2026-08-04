"""Placeholder virustotal provider.

External lookups are intentionally off by default. Implement this provider by
subclassing CTIProvider and never upload sample files in v1.
"""

from kursak.models.schemas import CTIEnrichmentResult


def disabled_result(indicator: str, indicator_type: str) -> CTIEnrichmentResult:
    return CTIEnrichmentResult(
        provider="virustotal",
        indicator=indicator,
        indicator_type=indicator_type,
        error="provider not configured",
    )
