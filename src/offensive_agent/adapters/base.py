from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import hashlib
from pathlib import Path
import shutil
import subprocess
from typing import Sequence

from offensive_agent.models import Action, ObservationEvent


@dataclass(frozen=True)
class ToolExecutionContext:
    mission_id: str
    job_id: str


class ToolAdapter(ABC):
    capability: str
    tool_name: str
    binary: str
    scope_required: bool = True
    description: str = ""
    parameter_schema: dict[str, object] = {}

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def availability_reason(self) -> str | None:
        if self.available():
            return None
        return f"{self.binary} binary is not available in PATH"

    def version_command(self) -> Sequence[str]:
        return (self.binary, "--version")

    def provenance(self) -> dict[str, str | None]:
        executable = shutil.which(self.binary)
        if executable is None:
            return {
                "tool": self.tool_name,
                "binary": self.binary,
                "path": None,
                "sha256": None,
                "version": None,
            }
        digest = hashlib.sha256()
        with Path(executable).open("rb") as binary_file:
            for chunk in iter(lambda: binary_file.read(1024 * 1024), b""):
                digest.update(chunk)
        version: str | None = None
        try:
            result = subprocess.run(
                list(self.version_command()),
                check=False,
                capture_output=True,
                timeout=5,
            )
            output = (result.stdout or result.stderr).decode("utf-8", errors="replace")
            if output.strip():
                version = output.strip().splitlines()[0][:500]
        except (OSError, subprocess.SubprocessError):
            pass
        return {
            "tool": self.tool_name,
            "binary": self.binary,
            "path": str(Path(executable).resolve()),
            "sha256": digest.hexdigest(),
            "version": version,
        }

    @abstractmethod
    def build_command(self, action: Action) -> Sequence[str]:
        raise NotImplementedError

    def build_execution_command(
        self,
        action: Action,
        context: ToolExecutionContext,
    ) -> Sequence[str]:
        del context
        return self.build_command(action)

    @abstractmethod
    def parse(
        self,
        *,
        mission_id: str,
        evidence_id: str,
        stdout: bytes,
        stderr: bytes,
    ) -> list[ObservationEvent]:
        raise NotImplementedError


class ToolUnavailableError(RuntimeError):
    pass
