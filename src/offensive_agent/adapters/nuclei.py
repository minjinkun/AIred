from __future__ import annotations

import hashlib
import json
import subprocess
from typing import Any, Sequence

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.adapters.url_target import require_http_url
from offensive_agent.models import Action, ObservationEvent, Relation


class NucleiAdapter(ToolAdapter):
    capability = "scan_http_templates"
    tool_name = "nuclei"
    binary = "nuclei"
    description = (
        "Run bounded non-intrusive templates against an observed HTTP endpoint; "
        "matches remain unverified hypotheses."
    )
    parameter_schema = {
        "rate": {"type": "integer", "minimum": 1, "maximum": 50},
        "severity": {
            "type": "string",
            "description": "comma-separated subset of info,low,medium,high,critical",
        },
    }

    def version_command(self) -> Sequence[str]:
        return (self.binary, "-version")

    def provenance(self) -> dict[str, str | None]:
        result = super().provenance()
        templates_version: str | None = None
        if result["path"] is not None:
            try:
                completed = subprocess.run(
                    [self.binary, "-templates-version"],
                    check=False,
                    capture_output=True,
                    timeout=10,
                )
                output = (completed.stdout or completed.stderr).decode(
                    "utf-8", errors="replace"
                )
                if output.strip():
                    templates_version = output.strip().splitlines()[0][:500]
            except (OSError, subprocess.SubprocessError):
                pass
        result["templates_version"] = templates_version
        return result

    def build_command(self, action: Action) -> Sequence[str]:
        require_http_url(action.target)
        rate = int(action.parameters.get("rate", 20))
        severity = str(
            action.parameters.get("severity", "info,low,medium,high,critical")
        )
        allowed_severities = {"info", "low", "medium", "high", "critical"}
        selected = {item.strip() for item in severity.split(",") if item.strip()}
        if not 1 <= rate <= 50:
            raise ValueError("nuclei rate must be between 1 and 50")
        if not selected or not selected.issubset(allowed_severities):
            raise ValueError(f"unsupported nuclei severity selection: {severity}")
        return (
            self.binary,
            "-u",
            action.target,
            "-jsonl",
            "-silent",
            "-no-color",
            "-omit-raw",
            "-omit-template",
            "-disable-update-check",
            "-no-interactsh",
            "-disable-redirects",
            "-exclude-tags",
            "intrusive,dos,fuzz,headless",
            "-severity",
            ",".join(sorted(selected)),
            "-rate-limit",
            str(rate),
            "-concurrency",
            "5",
        )

    def parse(
        self,
        *,
        mission_id: str,
        evidence_id: str,
        stdout: bytes,
        stderr: bytes,
    ) -> list[ObservationEvent]:
        del stderr
        events: list[ObservationEvent] = []
        for line_number, raw_line in enumerate(
            stdout.decode("utf-8", errors="replace").splitlines(), 1
        ):
            if not raw_line.strip():
                continue
            try:
                item: dict[str, Any] = json.loads(raw_line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"invalid nuclei JSON on line {line_number}: {error}"
                ) from error
            template_id = item.get("template-id") or item.get("templateID")
            matched_at = item.get("matched-at") or item.get("matched")
            if not isinstance(template_id, str) or not isinstance(matched_at, str):
                continue
            info = item.get("info") if isinstance(item.get("info"), dict) else {}
            matcher = item.get("matcher-name")
            identity = json.dumps(
                [template_id, matched_at, matcher], ensure_ascii=False, separators=(",", ":")
            )
            finding_key = (
                f"finding:{template_id}:"
                f"{hashlib.sha256(identity.encode()).hexdigest()[:16]}"
            )
            facts = {
                "template_id": template_id,
                "name": info.get("name"),
                "severity": info.get("severity", "unknown"),
                "tags": info.get("tags", []),
                "type": item.get("type"),
                "host": item.get("host"),
                "matched_at": matched_at,
                "matcher": matcher,
                "extracted_results": item.get("extracted-results", []),
                "verification": "unverified_scanner_match",
            }
            source_key = f"endpoint:{item.get('host') or matched_at}"
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="finding",
                    asset_key=finding_key,
                    facts=facts,
                    evidence_id=evidence_id,
                    relations=(Relation(source_key, "indicates", finding_key),),
                )
            )
        return events
