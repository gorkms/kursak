"""Tests for kursak.cti.mitre_mapper — MITRE ATT&CK Linux mapping."""

from kursak.cti.mitre_mapper import MitreMapper
from kursak.models.schemas import (
    CapaCapability,
    CapaCapabilityResult,
    ELFAnalysisResult,
    StringExtractionResult,
    SuspiciousSymbol,
)


class TestMitreMapper:
    def _mapper(self):
        return MitreMapper()

    def test_empty_inputs(self):
        result = self._mapper().map_artifacts()
        assert result.total_techniques == 0

    def test_command_execution_mapped(self):
        elf = ELFAnalysisResult(
            is_elf=True,
            suspicious_symbols=[SuspiciousSymbol(symbol="system", category="command_execution")],
            high_entropy_sections=[],
            packer_indicators=[],
        )
        result = self._mapper().map_artifacts(elf_res=elf)
        tids = {t.technique_id for t in result.techniques}
        assert "T1059.004" in tids

    def test_network_mapped(self):
        elf = ELFAnalysisResult(
            is_elf=True,
            suspicious_symbols=[SuspiciousSymbol(symbol="socket", category="network_client")],
            high_entropy_sections=[],
            packer_indicators=[],
        )
        result = self._mapper().map_artifacts(elf_res=elf)
        tids = {t.technique_id for t in result.techniques}
        assert "T1071" in tids

    def test_cron_persistence(self):
        strings = StringExtractionResult(
            strings=[],
            total_strings=0,
            cron_artifacts=["/etc/crontab"],
        )
        result = self._mapper().map_artifacts(strings_res=strings)
        tids = {t.technique_id for t in result.techniques}
        assert "T1053.003" in tids

    def test_systemd_persistence(self):
        strings = StringExtractionResult(
            strings=[],
            total_strings=0,
            systemd_artifacts=["/etc/systemd/system/evil.service"],
        )
        result = self._mapper().map_artifacts(strings_res=strings)
        tids = {t.technique_id for t in result.techniques}
        assert "T1543.002" in tids

    def test_preload_hijacking(self):
        strings = StringExtractionResult(
            strings=[],
            total_strings=0,
            preload_artifacts=["LD_PRELOAD=/tmp/evil.so"],
        )
        result = self._mapper().map_artifacts(strings_res=strings)
        tids = {t.technique_id for t in result.techniques}
        assert "T1574.006" in tids

    def test_deduplication(self):
        """Same technique from ELF + strings should not duplicate."""
        elf = ELFAnalysisResult(
            is_elf=True,
            suspicious_symbols=[SuspiciousSymbol(symbol="dlopen", category="dynamic_loading")],
            high_entropy_sections=[],
            packer_indicators=[],
        )
        strings = StringExtractionResult(
            strings=[],
            total_strings=0,
            preload_artifacts=["LD_PRELOAD=/tmp/evil.so"],
        )
        result = self._mapper().map_artifacts(elf_res=elf, strings_res=strings)
        tid_list = [t.technique_id for t in result.techniques]
        assert tid_list.count("T1574.006") == 1

    def test_capa_integration(self):
        capa = [
            CapaCapabilityResult(
                capabilities=[
                    CapaCapability(name="create process", attack_techniques=["T1106"]),
                ]
            )
        ]
        result = self._mapper().map_artifacts(capa_results=capa)
        tids = {t.technique_id for t in result.techniques}
        assert "T1106" in tids
