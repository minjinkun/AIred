from __future__ import annotations

import ipaddress
import json
from typing import Any, Sequence

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.models import Action, ObservationEvent


class IpRouteAdapter(ToolAdapter):
    capability = "observe_local_network"
    tool_name = "ip-route"
    binary = "ip"
    scope_required = False
    description = "Observe IPv4 routes visible inside the current execution namespace."

    def version_command(self) -> Sequence[str]:
        return (self.binary, "-Version")

    def build_command(self, action: Action) -> Sequence[str]:
        if action.target != "local":
            raise ValueError("ip-route target must be 'local'")
        return (self.binary, "-json", "-4", "route", "show", "table", "main")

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
            raise ValueError("ip route JSON must be a list")

        events: list[ObservationEvent] = []
        for route in decoded:
            if not isinstance(route, dict):
                continue
            destination = str(route.get("dst", "default"))
            if destination == "default":
                events.append(self._default_route_event(mission_id, evidence_id, route))
                continue
            try:
                network = ipaddress.ip_network(destination, strict=False)
            except ValueError:
                continue
            if network.version != 4 or self._skip_network(network):
                continue
            cidr = str(network)
            facts = self._route_facts(route)
            facts.update({"cidr": cidr, "origin": "local_route_table"})
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="network",
                    asset_key=f"network:{cidr}",
                    facts=facts,
                    evidence_id=evidence_id,
                )
            )
        return events

    def _default_route_event(
        self,
        mission_id: str,
        evidence_id: str,
        route: dict[str, Any],
    ) -> ObservationEvent:
        device = str(route.get("dev", "unknown"))
        facts = self._route_facts(route)
        facts.update({"destination": "default", "origin": "local_route_table"})
        return ObservationEvent(
            mission_id=mission_id,
            source_tool=self.tool_name,
            asset_type="route",
            asset_key=f"route:default:{device}",
            facts=facts,
            evidence_id=evidence_id,
        )

    @staticmethod
    def _route_facts(route: dict[str, Any]) -> dict[str, Any]:
        return {
            key: route[key]
            for key in ("dev", "gateway", "prefsrc", "protocol", "scope", "type")
            if key in route
        }

    @staticmethod
    def _skip_network(
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    ) -> bool:
        return (
            network.is_loopback
            or network.is_link_local
            or network.is_multicast
            or network.is_unspecified
        )
