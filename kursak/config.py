"""Configuration management for kursak."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_VALID_REPORT_FORMATS = {"json", "markdown", "html"}
_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="KURSAK_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    max_file_size_mb: int = Field(100, ge=1, le=4096)
    max_archive_size_mb: int = Field(500, ge=1, le=4096)
    max_extracted_size_mb: int = Field(2000, ge=1, le=10240)
    max_archive_file_count: int = Field(1000, ge=1, le=50000)
    max_archive_nesting_depth: int = Field(5, ge=1, le=20)
    archive_default_passwords: list[str] = Field(
        default_factory=lambda: ["infected", "malware", "infected123"]
    )
    analysis_timeout_seconds: int = Field(60, ge=5, le=3600)
    enable_external_enrichment: bool = False
    virustotal_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    urlhaus_enabled: bool = True
    default_report_format: str = "markdown"
    reports_dir: Path = Path("reports")
    yara_rules_dir: Path = Path("rules/yara")
    db_path: Path = Path("~/.kursak/history.db").expanduser()
    log_level: str = "INFO"
    log_json: bool = False
    defang_iocs: bool = True

    @field_validator("default_report_format")
    @classmethod
    def validate_format(cls, value: str) -> str:
        value = value.lower().strip()
        if value not in _VALID_REPORT_FORMATS:
            raise ValueError(f"Unsupported report format: {value}")
        return value

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        value = value.upper().strip()
        if value not in _VALID_LOG_LEVELS:
            raise ValueError(f"Unsupported log level: {value}")
        return value

    def safe_dump(self) -> dict[str, Any]:
        data = self.model_dump()
        for key in ("virustotal_api_key", "abuseipdb_api_key"):
            data[key] = "***REDACTED***" if data.get(key) else None
        for key, val in list(data.items()):
            if isinstance(val, Path):
                data[key] = str(val)
        return data

    def get_secret_value(self, field_name: str) -> str | None:
        value = getattr(self, field_name, None)
        if isinstance(value, SecretStr):
            return value.get_secret_value()
        return None


_settings: Settings | None = None


def load_settings(**overrides: Any) -> Settings:
    global _settings
    clean = {k: v for k, v in overrides.items() if v is not None}
    if _settings is None or clean:
        _settings = Settings(**clean)
    return _settings


def reset_settings() -> None:
    global _settings
    _settings = None
