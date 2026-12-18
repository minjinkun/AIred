from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from typing import Any, Sequence

from offensive_agent.models import Artifact, new_id, utc_now


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def save(
        self,
        *,
        mission_id: str,
        job_id: str,
        command: Sequence[str],
        return_code: int,
        stdout: bytes,
        stderr: bytes,
        started_at: str,
        finished_at: str | None = None,
        tool_provenance: dict[str, Any] | None = None,
        execution_error: str | None = None,
        truncated: bool = False,
    ) -> Artifact:
        evidence_id = new_id("evidence")
        directory = self.root / mission_id / job_id / evidence_id
        directory.mkdir(parents=True, exist_ok=False)

        stdout_path = directory / "stdout.bin"
        stderr_path = directory / "stderr.bin"
        stdout_path.write_bytes(stdout)
        stderr_path.write_bytes(stderr)

        manifest = {
            "evidence_id": evidence_id,
            "mission_id": mission_id,
            "job_id": job_id,
            "command": list(command),
            "return_code": return_code,
            "started_at": started_at,
            "finished_at": finished_at or utc_now(),
            "tool": tool_provenance or {},
            "execution_error": execution_error,
            "truncated": truncated,
            "stdout": {"file": "stdout.bin", "sha256": _sha256(stdout), "bytes": len(stdout)},
            "stderr": {"file": "stderr.bin", "sha256": _sha256(stderr), "bytes": len(stderr)},
        }
        manifest_bytes = json.dumps(
            manifest, ensure_ascii=False, sort_keys=True, indent=2
        ).encode()
        manifest_path = directory / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)

        return Artifact(
            evidence_id=evidence_id,
            mission_id=mission_id,
            job_id=job_id,
            directory=str(directory),
            stdout_sha256=_sha256(stdout),
            stderr_sha256=_sha256(stderr),
            manifest_sha256=_sha256(manifest_bytes),
        )

    @staticmethod
    def as_dict(artifact: Artifact) -> dict[str, str]:
        return asdict(artifact)
