"""Optional YARA integration."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from kursak.core.exceptions import TriageError
from kursak.models.schemas import Severity, YaraMatch, YaraMatchResult, YaraStringMatch


class YaraMissingError(TriageError):
    pass


class YaraScanner:
    def __init__(self, rules_dir: Path | str, timeout: int = 60) -> None:
        try:
            import yara  # type: ignore
        except Exception as exc:
            raise YaraMissingError(
                "yara-python is not installed. Install with: pip install 'kursak[yara]'"
            ) from exc
        self.yara = yara
        self.rules_dir = Path(rules_dir)
        self.timeout = timeout
        self.rules: Any | None = None
        self.errors: list[str] = []
        self.rules_loaded = 0
        self._compile()

    def _compile(self) -> None:
        files = {
            str(p.relative_to(self.rules_dir)): str(p)
            for p in self.rules_dir.rglob("*")
            if p.suffix.lower() in (".yar", ".yara")
        }
        self.rules_loaded = len(files)
        if not files:
            return
        try:
            self.rules = self.yara.compile(filepaths=files, error_on_warning=False)
        except Exception as exc:
            self.errors.append(str(exc))

    def scan(self, target_file: Path | str) -> YaraMatchResult:
        if self.rules is None:
            return YaraMatchResult(rules_loaded=self.rules_loaded, errors=self.errors)
        start = time.time()
        parsed = []
        try:
            raw = self.rules.match(filepath=str(target_file), timeout=self.timeout)
        except Exception as exc:
            return YaraMatchResult(rules_loaded=self.rules_loaded, errors=[*self.errors, str(exc)])
        for m in raw:
            strings = []
            for item in getattr(m, "strings", [])[:20]:
                # Support older tuple API and newer StringMatch API.
                if isinstance(item, tuple):
                    offset, identifier, data = item
                    preview = (
                        bytes(data).hex()[:120]
                        if isinstance(data, (bytes, bytearray))
                        else str(data)[:120]
                    )
                    strings.append(
                        YaraStringMatch(
                            identifier=str(identifier),
                            offset=int(offset),
                            length=len(data),
                            data_preview=preview,
                        )
                    )
                else:
                    strings.append(
                        YaraStringMatch(
                            identifier=str(getattr(item, "identifier", "")), offset=None
                        )
                    )
            sev = (
                Severity(str(getattr(m, "meta", {}).get("severity", "medium")).lower())
                if str(getattr(m, "meta", {}).get("severity", "medium")).lower()
                in Severity._value2member_map_
                else Severity.MEDIUM
            )
            parsed.append(
                YaraMatch(
                    rule_name=m.rule,
                    namespace=getattr(m, "namespace", None),
                    tags=list(getattr(m, "tags", [])),
                    meta=dict(getattr(m, "meta", {}) or {}),
                    strings=strings,
                    severity=sev,
                )
            )
        return YaraMatchResult(
            rules_loaded=self.rules_loaded,
            rules_matched=len(parsed),
            scan_duration_ms=(time.time() - start) * 1000,
            matches=parsed,
            errors=self.errors,
        )
