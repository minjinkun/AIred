from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.models import Action, ObservationEvent, Relation


HOSTNAME_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class ReverseDnsAdapter(ToolAdapter):
    capability = "resolve_reverse_dns"
    tool_name = "system-resolver"
    binary = sys.executable
    description = "Resolve PTR names for one observed IP address."
    parameter_schema = {
        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 30},
    }

    def version_command(self) -> Sequence[str]:
        return (self.binary, "--version")

    def provenance(self) -> dict[str, Any]:
        result: dict[str, Any] = super().provenance()
        worker_path = Path(__file__).resolve().parents[1] / "dns_worker.py"
        result["worker_path"] = str(worker_path)
        result["worker_sha256"] = self._file_sha256(worker_path)
        return result

    def build_command(self, action: Action) -> Sequence[str]:
        try:
            address = str(ipaddress.ip_address(action.target))
        except ValueError:
            raise ValueError("reverse DNS target must be one observed IP address") from None
        timeout_seconds = int(action.parameters.get("timeout_seconds", 5))
        if not 1 <= timeout_seconds <= 30:
            raise ValueError("timeout_seconds must be between 1 and 30")
        return (
            self.binary,
            "-m",
            "offensive_agent.dns_worker",
            "--address",
            address,
            "--timeout-seconds",
            str(timeout_seconds),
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
        decoded = json.loads(stdout.decode("utf-8", errors="strict"))
        if not isinstance(decoded, dict) or decoded.get("schema") != "aired.dns.v1":
            raise ValueError("unexpected reverse DNS worker output schema")
        try:
            address = str(ipaddress.ip_address(str(decoded.get("address", ""))))
        except ValueError:
            raise ValueError("reverse DNS output has an invalid address") from None
        raw_addresses = decoded.get("addresses", [])
        addresses = []
        if isinstance(raw_addresses, list):
            for value in raw_addresses[:50]:
                try:
                    addresses.append(str(ipaddress.ip_address(str(value))))
                except ValueError:
                    continue
        names = decoded.get("names", [])
        if not isinstance(names, list):
            raise ValueError("reverse DNS output names must be a list")
        host_key = f"host:{address}"
        events: list[ObservationEvent] = []
        observed_names: set[str] = set()
        for raw_name in names[:100]:
            name = self._hostname(raw_name)
            if name is None or name in observed_names:
                continue
            observed_names.add(name)
            hostname_key = f"hostname:{name}"
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="hostname",
                    asset_key=hostname_key,
                    facts={
                        "name": name,
                        "addresses": list(dict.fromkeys(addresses)),
                        "origin": "reverse_dns",
                    },
                    evidence_id=evidence_id,
                    relations=(Relation(host_key, "has_reverse_dns", hostname_key),),
                )
            )
        return events

    @staticmethod
    def _hostname(value: object) -> str | None:
        if not isinstance(value, str):
            return None
        candidate = value.strip().lower().rstrip(".")
        if not candidate or len(candidate) > 253:
            return None
        try:
            ascii_name = candidate.encode("idna").decode("ascii")
        except UnicodeError:
            return None
        labels = ascii_name.split(".")
        if any(not HOSTNAME_LABEL.fullmatch(label) for label in labels):
            return None
        return ascii_name

    @staticmethod
    def _file_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as source_file:
            for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
