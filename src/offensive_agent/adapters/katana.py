from __future__ import annotations

import json
from typing import Any, Sequence

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.adapters.url_target import (
    endpoint_facts,
    require_http_url,
    service_key_for,
)
from offensive_agent.models import Action, ObservationEvent, Relation


class KatanaAdapter(ToolAdapter):
    capability = "crawl_http"
    tool_name = "katana"
    binary = "katana"
    description = (
        "Crawl an observed HTTP endpoint on the same exact host and collect linked URLs."
    )
    parameter_schema = {
        "depth": {"type": "integer", "minimum": 1, "maximum": 5},
        "rate": {"type": "integer", "minimum": 1, "maximum": 100},
        "max_pages": {"type": "integer", "minimum": 1, "maximum": 1000},
        "javascript": {"type": "boolean"},
    }

    def version_command(self) -> Sequence[str]:
        return (self.binary, "-version")

    def build_command(self, action: Action) -> Sequence[str]:
        require_http_url(action.target)
        depth = int(action.parameters.get("depth", 2))
        rate = int(action.parameters.get("rate", 20))
        max_pages = int(action.parameters.get("max_pages", 200))
        javascript = action.parameters.get("javascript", True)
        if not 1 <= depth <= 5:
            raise ValueError("katana depth must be between 1 and 5")
        if not 1 <= rate <= 100:
            raise ValueError("katana rate must be between 1 and 100")
        if not 1 <= max_pages <= 1000:
            raise ValueError("katana max_pages must be between 1 and 1000")
        if not isinstance(javascript, bool):
            raise ValueError("katana javascript must be a boolean")
        command = [
            self.binary,
            "-u",
            action.target,
            "-depth",
            str(depth),
            "-field-scope",
            "fqdn",
            "-known-files",
            "robotstxt,sitemapxml",
            "-rate-limit",
            str(rate),
            "-concurrency",
            "5",
            "-max-domain-pages",
            str(max_pages),
            "-json",
            "-silent",
            "-no-color",
            "-omit-raw",
            "-omit-body",
        ]
        if javascript:
            command.append("-js-crawl")
        return tuple(command)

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
                    f"invalid katana JSON on line {line_number}: {error}"
                ) from error
            request = item.get("request") if isinstance(item.get("request"), dict) else {}
            response = (
                item.get("response") if isinstance(item.get("response"), dict) else {}
            )
            url = request.get("endpoint") or item.get("endpoint") or item.get("url")
            if not isinstance(url, str) or not url:
                continue
            try:
                facts = endpoint_facts(
                    url,
                    method=request.get("method"),
                    status_code=response.get("status_code"),
                    content_type=response.get("content_type"),
                    content_length=response.get("content_length"),
                    technologies=response.get("technologies")
                    or item.get("technologies"),
                    origin="crawl",
                )
            except ValueError:
                continue
            service_key = service_key_for(facts)
            endpoint_key = f"endpoint:{url}"
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="endpoint",
                    asset_key=endpoint_key,
                    facts=facts,
                    evidence_id=evidence_id,
                    relations=(Relation(service_key, "serves", endpoint_key),),
                )
            )
        return events
