from __future__ import annotations

import ipaddress
import json
from typing import Any, Sequence

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.models import Action, ObservationEvent, Relation


FAILED_STATES = {"FAILED", "INCOMPLETE", "NOARP", "NONE"}


class IpNeighborAdapter(ToolAdapter):
    capability = "observe_neighbors"
    tool_name = "ip-neighbor"
    binary = "ip"
    scope_required = False
    description = "Observe IPv4 neighbor-cache entries visible in this namespace."

    def version_command(self) -> Sequence[str]:
        return (self.binary, "-Version")

    def build_command(self, action: Action) -> Sequence[str]:
        if action.target != "local":
            raise ValueError("ip-neighbor target must be 'local'")
        return (self.binary, "-json", "-4", "neigh", "show")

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
        if not isinstance(decoded, list):
            raise ValueError("ip neighbor JSON must be a list")
        events: list[ObservationEvent] = []
        for item in decoded:
            if not isinstance(item, dict):
                continue
            address = self._address(item.get("dst"))
            device = item.get("dev")
            states = self._states(item.get("state"))
            if address is None or not isinstance(device, str) or not device:
                continue
            if states and states.issubset(FAILED_STATES):
                continue
            neighbor_key = f"neighbor:{address}@{device}"
            host_key = f"host:{address}"
            lladdr = item.get("lladdr")
            neighbor_facts: dict[str, Any] = {
                "address": address,
                "device": device,
                "states": sorted(states),
                "origin": "neighbor_cache",
            }
            host_facts: dict[str, Any] = {
                "address": address,
                "device": device,
                "state": "observed",
                "origin": "neighbor_cache",
            }
            if isinstance(lladdr, str) and lladdr:
                neighbor_facts["link_layer_address"] = lladdr.lower()
                host_facts["link_layer_address"] = lladdr.lower()
            events.extend(
                [
                    ObservationEvent(
                        mission_id=mission_id,
                        source_tool=self.tool_name,
                        asset_type="neighbor",
                        asset_key=neighbor_key,
                        facts=neighbor_facts,
                        evidence_id=evidence_id,
                    ),
                    ObservationEvent(
                        mission_id=mission_id,
                        source_tool=self.tool_name,
                        asset_type="host",
                        asset_key=host_key,
                        facts=host_facts,
                        evidence_id=evidence_id,
                        relations=(Relation(host_key, "observed_as", neighbor_key),),
                    ),
                ]
            )
        return events

    @staticmethod
    def _address(value: object) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        if (
            address.version != 4
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
        ):
            return None
        return str(address)

    @staticmethod
    def _states(value: object) -> set[str]:
        if isinstance(value, str):
            return {value.upper()}
        if isinstance(value, list):
            return {str(item).upper() for item in value if item}
        return set()
