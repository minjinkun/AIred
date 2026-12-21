from __future__ import annotations

import ipaddress
from typing import Sequence
import xml.etree.ElementTree as ET

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.models import Action, ObservationEvent, Relation


TIMINGS = {"T0", "T1", "T2", "T3", "T4", "T5"}


def _timing(action: Action) -> str:
    timing = str(action.parameters.get("timing", "T3"))
    if timing not in TIMINGS:
        raise ValueError(f"unsupported nmap timing: {timing}")
    return timing


def _ip_target(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("host scan target must be one observed IP address") from None
    return str(address)


def _service_target(value: str) -> tuple[str, int]:
    host: str
    raw_port: str
    if value.startswith("[") and "]:" in value:
        host, raw_port = value[1:].rsplit("]:", 1)
    elif value.count(":") == 1:
        host, raw_port = value.rsplit(":", 1)
    else:
        raise ValueError("service target must be an observed IP and port")
    host = _ip_target(host)
    try:
        port = int(raw_port)
    except ValueError:
        raise ValueError("service port must be an integer") from None
    if not 1 <= port <= 65535:
        raise ValueError("service port must be between 1 and 65535")
    return host, port


def _parse_nmap_xml(
    *,
    mission_id: str,
    evidence_id: str,
    stdout: bytes,
    source_tool: str,
    scan_origin: str,
    require_open_port: bool = False,
) -> list[ObservationEvent]:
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
        open_ports = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is not None and state.attrib.get("state") == "open":
                open_ports.append(port)
        if require_open_port and not open_ports:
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
                source_tool=source_tool,
                asset_type="host",
                asset_key=host_key,
                facts={
                    "address": ip_address,
                    "hostnames": hostnames,
                    "state": "up",
                    "scan_origin": scan_origin,
                },
                evidence_id=evidence_id,
            )
        )
        for port in open_ports:
            protocol = port.attrib.get("protocol", "tcp")
            port_number = int(port.attrib["portid"])
            service = port.find("service")
            service_facts = {
                "host": ip_address,
                "port": port_number,
                "protocol": protocol,
                "state": "open",
                "scan_origin": scan_origin,
            }
            if service is not None:
                for key in ("name", "product", "version", "extrainfo", "tunnel"):
                    if value := service.attrib.get(key):
                        service_facts[key] = value
            service_key = f"service:{protocol}:{ip_address}:{port_number}"
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=source_tool,
                    asset_type="service",
                    asset_key=service_key,
                    facts=service_facts,
                    evidence_id=evidence_id,
                    relations=(Relation(host_key, "exposes", service_key),),
                )
            )
    return events


class NmapAdapter(ToolAdapter):
    capability = "discover_network"
    tool_name = "nmap"
    binary = "nmap"
    description = "Discover hosts and common open TCP ports across an observed network."
    parameter_schema = {
        "timing": {"type": "string", "enum": ["T0", "T1", "T2", "T3", "T4", "T5"]},
        "top_ports": {"type": "integer", "minimum": 1, "maximum": 1000},
    }

    def build_command(self, action: Action) -> Sequence[str]:
        try:
            target = str(ipaddress.ip_network(action.target, strict=False))
        except ValueError:
            raise ValueError("network discovery target must be an observed CIDR") from None
        timing = _timing(action)
        top_ports = int(action.parameters.get("top_ports", 100))
        if not 1 <= top_ports <= 1000:
            raise ValueError("top_ports must be between 1 and 1000")
        return (
            self.binary,
            "-Pn",
            "-sT",
            f"-{timing}",
            "--top-ports",
            str(top_ports),
            "--open",
            "-oX",
            "-",
            target,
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
        return _parse_nmap_xml(
            mission_id=mission_id,
            evidence_id=evidence_id,
            stdout=stdout,
            source_tool=self.tool_name,
            scan_origin="network_breadth",
            require_open_port=True,
        )


class NmapHostScanAdapter(ToolAdapter):
    capability = "scan_host_ports"
    tool_name = "nmap"
    binary = "nmap"
    description = "Scan the full TCP port range of one observed host."
    parameter_schema = {
        "timing": {"type": "string", "enum": sorted(TIMINGS)},
    }

    def build_command(self, action: Action) -> Sequence[str]:
        target = _ip_target(action.target)
        timing = _timing(action)
        return (
            self.binary,
            "-Pn",
            "-sT",
            f"-{timing}",
            "-p-",
            "--open",
            "--max-retries",
            "2",
            "--host-timeout",
            "240s",
            "-oX",
            "-",
            target,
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
        return _parse_nmap_xml(
            mission_id=mission_id,
            evidence_id=evidence_id,
            stdout=stdout,
            source_tool=self.tool_name,
            scan_origin="full_tcp_port_scan",
        )


class NmapServiceAdapter(ToolAdapter):
    capability = "fingerprint_service"
    tool_name = "nmap"
    binary = "nmap"
    description = "Identify protocol, product, and version on one observed TCP service."
    parameter_schema = {
        "timing": {"type": "string", "enum": sorted(TIMINGS)},
        "version_intensity": {"type": "integer", "minimum": 0, "maximum": 9},
    }

    def build_command(self, action: Action) -> Sequence[str]:
        host, port = _service_target(action.target)
        timing = _timing(action)
        intensity = int(action.parameters.get("version_intensity", 7))
        if not 0 <= intensity <= 9:
            raise ValueError("version_intensity must be between 0 and 9")
        return (
            self.binary,
            "-Pn",
            "-sT",
            f"-{timing}",
            "-sV",
            "--version-intensity",
            str(intensity),
            "-p",
            str(port),
            "--open",
            "-oX",
            "-",
            host,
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
        return _parse_nmap_xml(
            mission_id=mission_id,
            evidence_id=evidence_id,
            stdout=stdout,
            source_tool=self.tool_name,
            scan_origin="service_fingerprint",
        )
