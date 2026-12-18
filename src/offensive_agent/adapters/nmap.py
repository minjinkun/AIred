from __future__ import annotations

from typing import Sequence
import xml.etree.ElementTree as ET

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.models import Action, ObservationEvent, Relation


class NmapAdapter(ToolAdapter):
    capability = "discover_network"
    tool_name = "nmap"
    binary = "nmap"
    description = "Discover live hosts, open TCP ports, and service metadata."
    parameter_schema = {
        "timing": {"type": "string", "enum": ["T0", "T1", "T2", "T3", "T4", "T5"]},
        "top_ports": {"type": "integer", "minimum": 1, "maximum": 65535},
    }

    def build_command(self, action: Action) -> Sequence[str]:
        timing = str(action.parameters.get("timing", "T3"))
        top_ports = int(action.parameters.get("top_ports", 1000))
        if not timing.startswith("T") or timing not in {"T0", "T1", "T2", "T3", "T4", "T5"}:
            raise ValueError(f"unsupported nmap timing: {timing}")
        if not 1 <= top_ports <= 65535:
            raise ValueError("top_ports must be between 1 and 65535")
        return (
            self.binary,
            "-Pn",
            f"-{timing}",
            "-sV",
            "--top-ports",
            str(top_ports),
            "-oX",
            "-",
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
        root = ET.fromstring(stdout)
        events: list[ObservationEvent] = []
        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.attrib.get("state") != "up":
                continue
            addresses = host.findall("address")
            ip_address = next(
                (
                    item.attrib["addr"]
                    for item in addresses
                    if item.attrib.get("addrtype") in {"ipv4", "ipv6"}
                ),
                None,
            )
            if not ip_address:
                continue
            host_key = f"host:{ip_address}"
            hostnames = [
                item.attrib["name"]
                for item in host.findall("./hostnames/hostname")
                if item.attrib.get("name")
            ]
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="host",
                    asset_key=host_key,
                    facts={"address": ip_address, "hostnames": hostnames, "state": "up"},
                    evidence_id=evidence_id,
                )
            )
            for port in host.findall("./ports/port"):
                state = port.find("state")
                if state is None or state.attrib.get("state") != "open":
                    continue
                protocol = port.attrib.get("protocol", "tcp")
                port_number = int(port.attrib["portid"])
                service = port.find("service")
                service_facts = {
                    "host": ip_address,
                    "port": port_number,
                    "protocol": protocol,
                    "state": "open",
                }
                if service is not None:
                    for key in ("name", "product", "version", "extrainfo", "tunnel"):
                        if value := service.attrib.get(key):
                            service_facts[key] = value
                service_key = f"service:{protocol}:{ip_address}:{port_number}"
                events.append(
                    ObservationEvent(
                        mission_id=mission_id,
                        source_tool=self.tool_name,
                        asset_type="service",
                        asset_key=service_key,
                        facts=service_facts,
                        evidence_id=evidence_id,
                        relations=(Relation(host_key, "exposes", service_key),),
                    )
                )
        return events
