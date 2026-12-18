from __future__ import annotations

import json
from typing import Any, Sequence
from urllib.parse import urlsplit

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.models import Action, ObservationEvent, Relation


class HttpxAdapter(ToolAdapter):
    capability = "fingerprint_http"
    tool_name = "httpx"
    binary = "httpx"
    description = "Probe an observed service and record HTTP endpoint metadata."

    def version_command(self) -> Sequence[str]:
        return (self.binary, "-version")

    def build_command(self, action: Action) -> Sequence[str]:
        return (
            self.binary,
            "-silent",
            "-json",
            "-u",
            action.target,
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
        for line_number, raw_line in enumerate(stdout.decode("utf-8", errors="replace").splitlines(), 1):
            if not raw_line.strip():
                continue
            try:
                item: dict[str, Any] = json.loads(raw_line)
            except json.JSONDecodeError as error:
                raise ValueError(f"invalid httpx JSON on line {line_number}: {error}") from error
            url = item.get("url")
            if not isinstance(url, str) or not url:
                continue
            parsed = urlsplit(url)
            host = str(item.get("host") or item.get("ip") or parsed.hostname or "")
            if not host:
                continue
            port = item.get("port") or parsed.port or (443 if parsed.scheme == "https" else 80)
            port = int(port)
            protocol = "tcp"
            host_key = f"host:{host}"
            service_key = f"service:{protocol}:{host}:{port}"
            endpoint_key = f"endpoint:{url}"

            facts: dict[str, Any] = {
                "url": url,
                "scheme": parsed.scheme,
                "host": host,
                "port": port,
                "origin": "http_probe",
            }
            field_map = {
                "status_code": "status_code",
                "title": "title",
                "webserver": "webserver",
                "content_type": "content_type",
                "content_length": "content_length",
                "tech": "technologies",
                "final_url": "final_url",
            }
            for source, destination in field_map.items():
                if source in item and item[source] is not None:
                    facts[destination] = item[source]
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="endpoint",
                    asset_key=endpoint_key,
                    facts=facts,
                    evidence_id=evidence_id,
                    relations=(
                        Relation(host_key, "exposes", service_key),
                        Relation(service_key, "serves", endpoint_key),
                    ),
                )
            )
        return events
