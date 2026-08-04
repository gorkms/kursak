"""Explainable Linux-aware risk scoring."""

from __future__ import annotations

from kursak.models.schemas import (
    CapaCapabilityResult,
    CTIEnrichmentResult,
    ELFAnalysisResult,
    FileMetadata,
    HashResult,
    IOCEntry,
    IOCResult,
    MitreMappingResult,
    RiskFactor,
    RiskScoreResult,
    Severity,
    StringExtractionResult,
    Verdict,
    YaraMatchResult,
)

_RULES: dict[str, tuple[int, int]] = {
    "high_entropy_section": (12, 12),
    "stripped_binary": (3, 3),
    "statically_linked_binary": (4, 4),
    "suspicious_symbols": (2, 8),
    "command_execution_symbols": (3, 8),
    "network_symbols": (3, 8),
    "server_socket_symbols": (6, 12),
    "privilege_change_symbols": (4, 8),
    "anti_debugging_symbols": (8, 8),
    "dynamic_loading_symbols": (4, 8),
    "memory_manipulation_symbols": (8, 12),
    "packer_indicators": (12, 12),
    "persistence_artifacts": (20, 20),
    "ld_preload_indicator": (20, 20),
    "temp_directory_execution": (5, 10),
    "dev_shm_usage": (8, 10),
    "proc_filesystem_access": (1, 3),
    "ssh_artifacts": (15, 15),
    "credential_file_references": (15, 15),
    "suspicious_shell_commands": (10, 20),
    "suspicious_network_iocs": (3, 10),
    "behavior_combo": (12, 36),
    "yara_matches": (25, 50),
    "capa_capabilities": (10, 30),
    "mitre_mapping": (2, 10),
    "known_malicious_cti": (25, 50),
}


class RiskScorer:
    def __init__(self) -> None:
        self.factors: list[RiskFactor] = []
        self._points = {key: 0 for key in _RULES}

    def add(self, category: str, evidence: str, source: str, confidence: float = 0.8) -> None:
        if category not in _RULES:
            return
        points, cap = _RULES[category]
        if self._points[category] >= cap:
            return
        actual = min(points, cap - self._points[category])
        self._points[category] += actual
        self.factors.append(
            RiskFactor(
                category=category,
                points=actual,
                evidence=evidence,
                source_module=source,
                confidence=confidence,
            )
        )

    def compute(
        self,
        metadata: FileMetadata | None = None,
        hash_res: HashResult | None = None,
        elf_res: ELFAnalysisResult | None = None,
        strings_res: StringExtractionResult | None = None,
        ioc_res: IOCResult | None = None,
        yara_results: YaraMatchResult | None = None,
        capa_results: list[CapaCapabilityResult] | None = None,
        mitre_results: MitreMappingResult | None = None,
        cti_results: list[CTIEnrichmentResult] | None = None,
    ) -> RiskScoreResult:
        self.factors.clear()
        self._points = {key: 0 for key in _RULES}

        if elf_res:
            for sec in elf_res.high_entropy_sections:
                self.add("high_entropy_section", f"High entropy section: {sec}", "elf_analyzer")
            if elf_res.is_stripped:
                self.add("stripped_binary", "ELF symbol table is stripped", "elf_analyzer", 0.45)
            if elf_res.is_static:
                self.add(
                    "statically_linked_binary",
                    "Binary appears statically linked",
                    "elf_analyzer",
                    0.6,
                )
            for p in elf_res.packer_indicators:
                self.add("packer_indicators", p, "elf_analyzer")
            for sym in elf_res.suspicious_symbols:
                category = {
                    "command_execution": "command_execution_symbols",
                    "network_client": "network_symbols",
                    "network_server": "server_socket_symbols",
                    "privilege_change": "privilege_change_symbols",
                    "anti_debugging": "anti_debugging_symbols",
                    "dynamic_loading": "dynamic_loading_symbols",
                    "memory_manipulation": "memory_manipulation_symbols",
                }.get(sym.category, "suspicious_symbols")
                self.add(
                    category,
                    f"{sym.symbol}: {sym.description or sym.category}",
                    "elf_analyzer",
                    min(sym.confidence, 0.7),
                )

        if strings_res:
            for item in strings_res.persistence_paths[:5]:
                self.add("persistence_artifacts", item, "strings")
            for item in strings_res.preload_artifacts[:3]:
                self.add("ld_preload_indicator", item, "strings", 0.9)
            for item in strings_res.temp_paths[:3]:
                self.add("temp_directory_execution", item, "strings", 0.7)
            for item in strings_res.dev_shm_paths[:3]:
                self.add("dev_shm_usage", item, "strings", 0.8)
            for item in strings_res.proc_paths[:3]:
                self.add("proc_filesystem_access", item, "strings", 0.5)
            for item in strings_res.ssh_artifacts[:3]:
                low = item.lower()
                if any(
                    marker in low
                    for marker in (
                        "authorized_keys",
                        "id_rsa",
                        "id_ed25519",
                        "/.ssh/",
                        "/root/.ssh",
                    )
                ):
                    self.add("ssh_artifacts", item, "strings", 0.8)
            for item in [
                x
                for x in strings_res.linux_paths
                if x in ("/etc/passwd", "/etc/shadow", "/etc/sudoers")
            ][:3]:
                self.add("credential_file_references", item, "strings", 0.85)
            for item in strings_res.shell_commands[:5]:
                self.add("suspicious_shell_commands", item, "strings", 0.7)

        external: list[IOCEntry] = []
        if ioc_res:
            external = [
                i
                for i in ioc_res.indicators
                if i.ioc_type.value in ("url", "domain", "ipv4", "ipv6")
                and not i.is_private
                and i.severity not in (Severity.INFO, Severity.LOW)
            ]
            for ioc_entry in external[:3]:
                self.add("suspicious_network_iocs", ioc_entry.raw_value, "ioc_extractor", 0.75)

        if elf_res and strings_res:
            cats = {s.category for s in elf_res.suspicious_symbols}
            has_network = bool(external)
            has_cred = any(
                x in strings_res.linux_paths for x in ("/etc/passwd", "/etc/shadow", "/etc/sudoers")
            )
            if "command_execution" in cats and has_network:
                self.add(
                    "behavior_combo",
                    "command execution indicator combined with network evidence",
                    "risk_score",
                    0.85,
                )
            if "privilege_change" in cats and has_cred:
                self.add(
                    "behavior_combo",
                    "privilege-change symbol combined with credential file reference",
                    "risk_score",
                    0.85,
                )
            if strings_res.preload_artifacts and "dynamic_loading" in cats:
                self.add(
                    "behavior_combo",
                    "LD_PRELOAD/preload artifact combined with dynamic loading",
                    "risk_score",
                    0.9,
                )
            if (strings_res.temp_paths or strings_res.dev_shm_paths) and {
                "command_execution",
                "memory_manipulation",
            }.intersection(cats):
                self.add(
                    "behavior_combo",
                    "temporary execution path combined with execution/memory behavior",
                    "risk_score",
                    0.8,
                )

        if yara_results:
            for match in yara_results.matches:
                self.add(
                    "yara_matches", f"YARA rule matched: {match.rule_name}", "yara_scanner", 0.9
                )
        if capa_results:
            for result in capa_results:
                for cap in result.capabilities[:5]:
                    self.add("capa_capabilities", cap.name, "capa_runner", 0.75)
        if mitre_results:
            for tech in mitre_results.techniques[:5]:
                self.add(
                    "mitre_mapping",
                    f"{tech.technique_id} {tech.technique_name}",
                    "mitre_mapper",
                    tech.confidence,
                )
        if cti_results:
            for cti_item in cti_results:
                if (cti_item.malicious or 0) > 0 or (cti_item.suspicious or 0) > 0:
                    self.add(
                        "known_malicious_cti",
                        f"{cti_item.provider} flagged {cti_item.indicator}",
                        "cti_enrichment",
                        0.9,
                    )

        score = min(100, sum(f.points for f in self.factors))
        verdict = (
            Verdict.LOW
            if score < 25
            else Verdict.MEDIUM
            if score < 50
            else Verdict.HIGH
            if score < 75
            else Verdict.CRITICAL
        )
        return RiskScoreResult(score=score, verdict=verdict, factors=self.factors)


def compute_risk_score(**kwargs) -> RiskScoreResult:
    return RiskScorer().compute(**kwargs)
