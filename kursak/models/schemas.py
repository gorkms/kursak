"""Pydantic data contracts used by all kursak modules.
The models are intentionally JSON-friendly so reports can be stored, passed to
SIEM/SOAR tools, or rendered into Markdown/HTML without module-specific hacks.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    LINUX_PATH = "linux_path"
    SSH_ARTIFACT = "ssh_artifact"
    SYSTEMD_ARTIFACT = "systemd_artifact"
    CRON_ARTIFACT = "cron_artifact"
    PRELOAD_ARTIFACT = "preload_artifact"
    COMMAND = "suspicious_command"
    USER_AGENT = "user_agent"


class ModuleStatus(BaseModel):
    module_name: str
    status: str
    error_message: str | None = None


class FileMetadata(BaseModel):
    file_name: str
    file_path: str
    file_size_bytes: int
    file_size_human: str
    extension: str | None = None
    magic_bytes: str | None = None
    magic_type: str | None = None
    is_elf: bool = False
    is_script: bool = False


class HashResult(BaseModel):
    md5: str
    sha1: str
    sha256: str
    sha512: str | None = None


class ELFSection(BaseModel):
    name: str
    section_type: str | None = None
    virtual_address: int = 0
    offset: int = 0
    size: int = 0
    entropy: float = 0.0
    flags: str | None = None


class ELFProgramHeader(BaseModel):
    segment_type: str
    offset: int
    virtual_address: int
    file_size: int
    memory_size: int
    flags: str | None = None


class SuspiciousSymbol(BaseModel):
    symbol: str
    category: str
    severity: Severity = Severity.MEDIUM
    description: str | None = None
    possible_mitre_technique: str | None = None
    confidence: float = 0.75


class ELFAnalysisResult(BaseModel):
    is_elf: bool = False
    elf_class: str = "unknown"
    endianness: str = "unknown"
    architecture: str = "unknown"
    elf_type: str = "unknown"
    entry_point: int | None = None
    is_pie: bool = False
    is_stripped: bool = False
    is_static: bool = False
    dynamic_libraries: list[str] = Field(default_factory=list)
    imported_symbols: list[str] = Field(default_factory=list)
    exported_symbols: list[str] = Field(default_factory=list)
    sections: list[ELFSection] = Field(default_factory=list)
    program_headers: list[ELFProgramHeader] = Field(default_factory=list)
    high_entropy_sections: list[str] = Field(default_factory=list)
    packer_indicators: list[str] = Field(default_factory=list)
    suspicious_symbols: list[SuspiciousSymbol] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class StringExtractionResult(BaseModel):
    total_strings: int = 0
    strings: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    email_addresses: list[str] = Field(default_factory=list)
    linux_paths: list[str] = Field(default_factory=list)
    suspicious_commands: list[str] = Field(default_factory=list)
    shell_commands: list[str] = Field(default_factory=list)
    persistence_paths: list[str] = Field(default_factory=list)
    ssh_artifacts: list[str] = Field(default_factory=list)
    temp_paths: list[str] = Field(default_factory=list)
    proc_paths: list[str] = Field(default_factory=list)
    dev_shm_paths: list[str] = Field(default_factory=list)
    systemd_artifacts: list[str] = Field(default_factory=list)
    cron_artifacts: list[str] = Field(default_factory=list)
    preload_artifacts: list[str] = Field(default_factory=list)
    base64_like: list[str] = Field(default_factory=list)
    user_agents: list[str] = Field(default_factory=list)
    crypto_keywords: list[str] = Field(default_factory=list)
    network_keywords: list[str] = Field(default_factory=list)
    suspicious_keywords: list[str] = Field(default_factory=list)


class IOCEntry(BaseModel):
    ioc_type: IOCType
    raw_value: str
    defanged_value: str | None = None
    source_module: str = "ioc_extractor"
    severity: Severity = Severity.INFO
    is_private: bool = False
    evidence: str | None = None


class IOCResult(BaseModel):
    total_iocs: int = 0
    unique_iocs: int = 0
    indicators: list[IOCEntry] = Field(default_factory=list)
    summary_by_type: dict[str, int] = Field(default_factory=dict)


class YaraStringMatch(BaseModel):
    identifier: str
    offset: int | None = None
    length: int | None = None
    data_preview: str | None = None


class YaraMatch(BaseModel):
    rule_name: str
    namespace: str | None = None
    tags: list[str] = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)
    strings: list[YaraStringMatch] = Field(default_factory=list)
    severity: Severity = Severity.MEDIUM


class YaraMatchResult(BaseModel):
    rules_loaded: int = 0
    rules_matched: int = 0
    scan_duration_ms: float = 0.0
    matches: list[YaraMatch] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class CapaCapability(BaseModel):
    name: str
    namespace: str | None = None
    attack_techniques: list[str] = Field(default_factory=list)
    mbc_objectives: list[str] = Field(default_factory=list)
    evidence_summary: str | None = None


class CapaCapabilityResult(BaseModel):
    capabilities: list[CapaCapability] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class MitreTechniqueResult(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    evidence: str
    confidence: float = 0.6
    source_module: str = "mitre_mapper"


class MitreMappingResult(BaseModel):
    total_techniques: int = 0
    techniques: list[MitreTechniqueResult] = Field(default_factory=list)
    note: str = "MITRE ATT&CK mappings are heuristic and require analyst review."


class CTIEnrichmentResult(BaseModel):
    provider: str
    indicator: str
    indicator_type: str
    malicious: int | None = None
    suspicious: int | None = None
    harmless: int | None = None
    undetected: int | None = None
    reputation: int | None = None
    tags: list[str] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    raw_summary: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class RiskFactor(BaseModel):
    category: str
    points: int
    evidence: str
    source_module: str
    confidence: float = 0.8


class RiskScoreResult(BaseModel):
    score: int = 0
    verdict: Verdict = Verdict.LOW
    factors: list[RiskFactor] = Field(default_factory=list)


class ExtractedPayloadInfo(BaseModel):
    file_name: str
    file_path: str
    file_size_bytes: int
    sha256: str
    is_primary: bool = False
    is_elf: bool = False
    is_executable: bool = False
    entropy: float = 0.0
    priority_score: float = 0.0


class ArchiveMetadata(BaseModel):
    format: str
    is_encrypted: bool = False
    password_used: str | None = None
    extracted_files_count: int = 0
    nested_archive_count: int = 0
    selected_payload_name: str
    selected_payload_sha256: str
    archive_sha256: str
    payloads: list[ExtractedPayloadInfo] = Field(default_factory=list)


class AnalysisReport(BaseModel):
    report_id: str
    tool_version: str
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    analysis_duration_ms: float = 0.0
    archive_metadata: ArchiveMetadata | None = None
    file_metadata: FileMetadata
    hashes: HashResult
    elf_analysis: ELFAnalysisResult | None = None
    string_extraction: StringExtractionResult | None = None
    extracted_iocs: IOCResult | None = None
    yara_matches: YaraMatchResult | None = None
    capa_results: list[CapaCapabilityResult] | None = None
    mitre_attack: MitreMappingResult | None = None
    cti_enrichment: list[CTIEnrichmentResult] | None = None
    risk_score: RiskScoreResult | None = None
    modules_executed: list[ModuleStatus] = Field(default_factory=list)
