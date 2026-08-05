"""Optional Mandiant capa subprocess integration."""

from __future__ import annotations

import json
import shutil

# Subprocess import required to invoke external Mandiant capa binary when requested by user
import subprocess  # nosec B404
from pathlib import Path

from kursak.core.exceptions import TriageError
from kursak.models.schemas import CapaCapability, CapaCapabilityResult


class CapaMissingError(TriageError):
    pass


class CapaRunner:
    def __init__(self, timeout: int = 120) -> None:
        self.timeout = timeout
        self.capa_path = shutil.which("capa")
        if not self.capa_path:
            raise CapaMissingError(
                "capa is not installed or not in PATH. Install capa separately to use --enable-capa."
            )

    def scan(self, target_file: Path | str) -> list[CapaCapabilityResult]:
        cmd = [self.capa_path or "capa", "-j", "-q", str(target_file)]
        try:
            # Safe subprocess execution: list-form command with resolved binary path and no shell=True
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout, check=False
            )  # nosec B603
        except subprocess.TimeoutExpired:
            return [CapaCapabilityResult(errors=[f"capa timeout after {self.timeout} seconds"])]
        except OSError as exc:
            return [CapaCapabilityResult(errors=[str(exc)])]
        if not result.stdout.strip().startswith("{"):
            return [CapaCapabilityResult(errors=[result.stderr.strip() or "capa returned no JSON"])]
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            return [CapaCapabilityResult(errors=[f"invalid capa JSON: {exc}"])]
        caps = []
        for name, rule in (data.get("rules") or {}).items():
            meta = rule.get("meta") or {}
            attacks = meta.get("attack") or []
            if not isinstance(attacks, list):
                attacks = [attacks]
            techs = [x.get("id") if isinstance(x, dict) else str(x) for x in attacks]
            caps.append(
                CapaCapability(
                    name=name,
                    namespace=meta.get("namespace"),
                    attack_techniques=[t for t in techs if t],
                    evidence_summary=str(meta.get("description") or ""),
                )
            )
        return [CapaCapabilityResult(capabilities=caps)] if caps else []
