"""Base CTI provider interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from kursak.models.schemas import CTIEnrichmentResult


class CTIProvider(ABC):
    name: str

    @abstractmethod
    def lookup(self, indicator: str, indicator_type: str) -> CTIEnrichmentResult:
        raise NotImplementedError
