from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
from typing import Any, Sequence
from urllib.parse import urlunsplit

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.adapters.url_target import (
    endpoint_facts,
    require_http_url,
    service_key_for,
)
from offensive_agent.models import Action, ObservationEvent, Relation


DEFAULT_WORDLIST = Path(__file__).parent.parent / "data" / "web_paths.txt"


class FfufAdapter(ToolAdapter):
    capability = "enumerate_http_content"
    tool_name = "ffuf"
    binary = "ffuf"
    description = (
        "Enumerate common paths below an observed HTTP endpoint with a bounded wordlist."
    )
    parameter_schema = {
        "rate": {"type": "integer", "minimum": 1, "maximum": 100},
        "timeout": {"type": "integer", "minimum": 1, "maximum": 30},
    }

    def __init__(self, wordlist: str | Path = DEFAULT_WORDLIST) -> None:
        self.wordlist = Path(wordlist).resolve()

    def available(self) -> bool:
        return shutil.which(self.binary) is not None and self.wordlist.is_file()

    def version_command(self) -> Sequence[str]:
        return (self.binary, "-V")

    def provenance(self) -> dict[str, str | None]:
        result = super().provenance()
        result["wordlist_path"] = str(self.wordlist)
        result["wordlist_sha256"] = (
            hashlib.sha256(self.wordlist.read_bytes()).hexdigest()
            if self.wordlist.is_file()
            else None
        )
        return result

    def build_command(self, action: Action) -> Sequence[str]:
        parsed = require_http_url(action.target)
        rate = int(action.parameters.get("rate", 20))
        timeout = int(action.parameters.get("timeout", 10))
        if not 1 <= rate <= 100:
            raise ValueError("ffuf rate must be between 1 and 100")
        if not 1 <= timeout <= 30:
            raise ValueError("ffuf timeout must be between 1 and 30")
        base_path = parsed.path.rstrip("/")
        fuzz_url = urlunsplit(
            (parsed.scheme, parsed.netloc, f"{base_path}/FUZZ", "", "")
        )
        return (
            self.binary,
            "-u",
            fuzz_url,
            "-w",
            str(self.wordlist),
            "-json",
            "-noninteractive",
            "-ac",
            "-rate",
            str(rate),
            "-timeout",
            str(timeout),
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
                    f"invalid ffuf JSON on line {line_number}: {error}"
                ) from error
            url = item.get("url")
            if not isinstance(url, str) or not url:
                continue
            try:
                facts = endpoint_facts(
                    url,
                    status_code=item.get("status"),
                    content_type=item.get("content-type"),
                    content_length=item.get("length"),
                    words=item.get("words"),
                    lines=item.get("lines"),
                    redirect_location=item.get("redirectlocation"),
                    origin="content_discovery",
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
