"""Heuristic MITRE ATT&CK for Linux mapper."""

from __future__ import annotations

from kursak.models.schemas import (
    CapaCapabilityResult,
    ELFAnalysisResult,
    MitreMappingResult,
    MitreTechniqueResult,
    StringExtractionResult,
)

MAPPINGS = {
    "command_execution": ("T1059.004", "Unix Shell", "Execution"),
    "network_client": ("T1071", "Application Layer Protocol", "Command and Control"),
    "network_server": ("T1095", "Non-Application Layer Protocol", "Command and Control"),
    "anti_debugging": ("T1622", "Debugger Evasion", "Defense Evasion"),
    "dynamic_loading": ("T1574.006", "Dynamic Linker Hijacking", "Persistence/Defense Evasion"),
    "memory_manipulation": ("T1027", "Obfuscated Files or Information", "Defense Evasion"),
    "privilege_change": ("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation"),
}


def _add(
    out: dict[str, MitreTechniqueResult],
    tid: str,
    name: str,
    tactic: str,
    evidence: str,
    conf: float,
    source: str,
) -> None:
    if tid not in out:
        out[tid] = MitreTechniqueResult(
            technique_id=tid,
            technique_name=name,
            tactic=tactic,
            evidence=evidence,
            confidence=conf,
            source_module=source,
        )


class MitreMapper:
    def map_artifacts(
        self,
        elf_res: ELFAnalysisResult | None = None,
        strings_res: StringExtractionResult | None = None,
        capa_results: list[CapaCapabilityResult] | None = None,
        **_: object,
    ) -> MitreMappingResult:
        out: dict[str, MitreTechniqueResult] = {}
        if elf_res:
            for sym in elf_res.suspicious_symbols:
                if sym.category in MAPPINGS:
                    tid, name, tactic = MAPPINGS[sym.category]
                    _add(
                        out,
                        tid,
                        name,
                        tactic,
                        f"Suspicious symbol {sym.symbol} ({sym.category})",
                        sym.confidence,
                        "elf_analyzer",
                    )
        if strings_res:
            if strings_res.cron_artifacts:
                _add(
                    out,
                    "T1053.003",
                    "Cron",
                    "Persistence",
                    strings_res.cron_artifacts[0],
                    0.8,
                    "strings",
                )
            if strings_res.systemd_artifacts:
                _add(
                    out,
                    "T1543.002",
                    "Systemd Service",
                    "Persistence",
                    strings_res.systemd_artifacts[0],
                    0.8,
                    "strings",
                )
            if strings_res.preload_artifacts:
                _add(
                    out,
                    "T1574.006",
                    "Dynamic Linker Hijacking",
                    "Persistence/Defense Evasion",
                    strings_res.preload_artifacts[0],
                    0.9,
                    "strings",
                )
            if strings_res.shell_commands:
                _add(
                    out,
                    "T1059.004",
                    "Unix Shell",
                    "Execution",
                    strings_res.shell_commands[0],
                    0.75,
                    "strings",
                )
            if strings_res.network_keywords or strings_res.urls:
                _add(
                    out,
                    "T1071",
                    "Application Layer Protocol",
                    "Command and Control",
                    "Network/C2 indicators in strings",
                    0.65,
                    "strings",
                )
        if capa_results:
            for result in capa_results:
                for cap in result.capabilities:
                    for tid in cap.attack_techniques:
                        _add(
                            out,
                            tid,
                            tid,
                            "Unknown",
                            f"capa capability: {cap.name}",
                            0.85,
                            "capa_runner",
                        )
        return MitreMappingResult(total_techniques=len(out), techniques=list(out.values()))
