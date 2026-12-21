from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.adapters.dns import ReverseDnsAdapter
from offensive_agent.models import Action, ObservationEvent, Relation


SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _split_target(value: str) -> tuple[str, int]:
    if value.startswith("[") and "]:" in value:
        host, raw_port = value[1:].rsplit("]:", 1)
    elif value.count(":") == 1:
        host, raw_port = value.rsplit(":", 1)
    else:
        raise ValueError("TLS target must be an observed IP and port")
    try:
        host = str(ipaddress.ip_address(host))
        port = int(raw_port)
    except ValueError:
        raise ValueError("TLS target must be an observed IP and port") from None
    if not 1 <= port <= 65535:
        raise ValueError("TLS port must be between 1 and 65535")
    return host, port


class TlsCertificateAdapter(ToolAdapter):
    capability = "inspect_tls"
    tool_name = "openssl"
    binary = "openssl"
    description = "Inspect TLS protocol, cipher, peer certificate, and SAN names."
    parameter_schema = {
        "server_name": {"type": "string", "maxLength": 253},
        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 30},
    }

    def version_command(self) -> Sequence[str]:
        return (self.binary, "version")

    def provenance(self) -> dict[str, Any]:
        result: dict[str, Any] = super().provenance()
        worker_path = Path(__file__).resolve().parents[1] / "tls_worker.py"
        python_path = Path(sys.executable).resolve()
        result.update(
            {
                "worker_path": str(worker_path),
                "worker_sha256": self._file_sha256(worker_path),
                "python_path": str(python_path),
                "python_sha256": self._file_sha256(python_path),
            }
        )
        return result

    def build_command(self, action: Action) -> Sequence[str]:
        host, port = _split_target(action.target)
        server_name = str(action.parameters.get("server_name", host))
        timeout_seconds = int(action.parameters.get("timeout_seconds", 10))
        if not server_name or len(server_name) > 253 or any(
            character.isspace() for character in server_name
        ):
            raise ValueError("invalid TLS server name")
        if not 1 <= timeout_seconds <= 30:
            raise ValueError("timeout_seconds must be between 1 and 30")
        return (
            sys.executable,
            "-m",
            "offensive_agent.tls_worker",
            "--target",
            f"{host}:{port}",
            "--server-name",
            server_name,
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
        if not isinstance(decoded, dict) or decoded.get("schema") != "aired.tls.v1":
            raise ValueError("unexpected TLS worker output schema")
        host, port = _split_target(str(decoded.get("target", "")))
        certificate = decoded.get("certificate")
        if certificate is None and decoded.get("tls_detected") is False:
            service_key = f"service:tcp:{host}:{port}"
            return [
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type="service",
                    asset_key=service_key,
                    facts={
                        "host": host,
                        "port": port,
                        "protocol": "tcp",
                        "tls_detected": False,
                        "tls_probe_error": decoded.get("probe_error"),
                        "origin": "tls_handshake",
                    },
                    evidence_id=evidence_id,
                )
            ]
        if not isinstance(certificate, dict):
            raise ValueError("TLS output is missing certificate metadata")
        fingerprint = str(certificate.get("sha256", "")).lower()
        if not SHA256_PATTERN.fullmatch(fingerprint):
            raise ValueError("TLS certificate has an invalid SHA-256 fingerprint")
        certificate_key = f"certificate:sha256:{fingerprint}"
        service_key = f"service:tcp:{host}:{port}"
        san_dns = self._san_dns(certificate.get("san_dns"))
        san_ip = self._san_ip(certificate.get("san_ip"))
        facts: dict[str, Any] = {
            "sha256": fingerprint,
            "target": f"{host}:{port}",
            "host": host,
            "port": port,
            "server_name": decoded.get("server_name"),
            "tls_detected": True,
            "protocol": decoded.get("protocol"),
            "cipher": decoded.get("cipher"),
            "subject": certificate.get("subject"),
            "issuer": certificate.get("issuer"),
            "serial": certificate.get("serial"),
            "not_before": certificate.get("not_before"),
            "not_after": certificate.get("not_after"),
            "san_dns": san_dns,
            "san_ip": san_ip,
            "origin": "tls_handshake",
        }
        events = [
            ObservationEvent(
                mission_id=mission_id,
                source_tool=self.tool_name,
                asset_type="certificate",
                asset_key=certificate_key,
                facts=facts,
                evidence_id=evidence_id,
                relations=(Relation(service_key, "presents", certificate_key),),
            )
        ]
        for name in san_dns:
            if name.startswith("*."):
                asset_type = "hostname_pattern"
                hostname_key = f"hostname-pattern:{name}"
            else:
                asset_type = "hostname"
                hostname_key = f"hostname:{name}"
            events.append(
                ObservationEvent(
                    mission_id=mission_id,
                    source_tool=self.tool_name,
                    asset_type=asset_type,
                    asset_key=hostname_key,
                    facts={"name": name, "origin": "tls_san"},
                    evidence_id=evidence_id,
                    relations=(Relation(certificate_key, "covers", hostname_key),),
                )
            )
        return events

    @staticmethod
    def _san_dns(value: object) -> list[str]:
        if not isinstance(value, list):
            return []
        result: list[str] = []
        for item in value[:200]:
            if isinstance(item, str) and item.startswith("*."):
                suffix = ReverseDnsAdapter._hostname(item[2:])
                name = f"*.{suffix}" if suffix else None
            else:
                name = ReverseDnsAdapter._hostname(item)
            if name and name not in result:
                result.append(name)
        return result

    @staticmethod
    def _san_ip(value: object) -> list[str]:
        if not isinstance(value, list):
            return []
        result: list[str] = []
        for item in value[:200]:
            try:
                address = str(ipaddress.ip_address(str(item)))
            except ValueError:
                continue
            if address not in result:
                result.append(address)
        return result

    @staticmethod
    def _file_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as source_file:
            for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
