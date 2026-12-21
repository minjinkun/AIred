from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess


PEM_PATTERN = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


def split_target(value: str) -> tuple[str, int]:
    if value.startswith("[") and "]:" in value:
        host, raw_port = value[1:].rsplit("]:", 1)
    elif value.count(":") == 1:
        host, raw_port = value.rsplit(":", 1)
    else:
        raise ValueError("TLS target must be an observed IP and port")
    host = str(ipaddress.ip_address(host))
    port = int(raw_port)
    if not 1 <= port <= 65535:
        raise ValueError("TLS port must be between 1 and 65535")
    return host, port


def parse_x509_output(output: str) -> dict[str, object]:
    fields: dict[str, object] = {
        "subject": None,
        "issuer": None,
        "serial": None,
        "not_before": None,
        "not_after": None,
        "sha256": None,
        "san_dns": [],
        "san_ip": [],
    }
    prefixes = {
        "subject=": "subject",
        "issuer=": "issuer",
        "serial=": "serial",
        "notBefore=": "not_before",
        "notAfter=": "not_after",
        "sha256 Fingerprint=": "sha256",
    }
    for raw_line in output.splitlines():
        line = raw_line.strip()
        for prefix, key in prefixes.items():
            if line.startswith(prefix):
                value = line[len(prefix) :].strip()
                if key == "sha256":
                    value = value.replace(":", "").lower()
                fields[key] = value
                break
    fields["san_dns"] = list(
        dict.fromkeys(
            match.rstrip(".").lower()
            for match in re.findall(r"DNS:([^,\s]+)", output)
        )
    )
    fields["san_ip"] = list(
        dict.fromkeys(re.findall(r"IP Address:([^,\s]+)", output))
    )
    return fields


def parse_handshake(output: str) -> tuple[str | None, str | None]:
    protocol_patterns = (
        r"Protocol version:\s*([^\s]+)",
        r"Protocol\s*:\s*([^\s]+)",
        r"New,\s*([^,\s]+),\s*Cipher is",
    )
    cipher_patterns = (
        r"Ciphersuite:\s*([^\s]+)",
        r"Cipher is\s*([^\s]+)",
        r"Cipher\s*:\s*([^\s]+)",
    )
    protocol = next(
        (
            match.group(1)
            for pattern in protocol_patterns
            if (match := re.search(pattern, output, re.IGNORECASE))
        ),
        None,
    )
    cipher = next(
        (
            match.group(1)
            for pattern in cipher_patterns
            if (match := re.search(pattern, output, re.IGNORECASE))
        ),
        None,
    )
    return protocol, cipher


def inspect_tls(
    target: str,
    *,
    server_name: str,
    timeout_seconds: int,
) -> dict[str, object]:
    host, port = split_target(target)
    if not server_name or len(server_name) > 253 or any(
        character.isspace() for character in server_name
    ):
        raise ValueError("invalid TLS server name")
    command = [
        "openssl",
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        server_name,
        "-showcerts",
    ]
    completed = subprocess.run(
        command,
        input=b"",
        capture_output=True,
        check=False,
        timeout=timeout_seconds,
    )
    combined = (completed.stdout + b"\n" + completed.stderr).decode(
        "utf-8", errors="replace"
    )
    certificate_match = PEM_PATTERN.search(combined)
    if certificate_match is None:
        protocol, cipher = parse_handshake(combined)
        return {
            "schema": "aired.tls.v1",
            "target": f"{host}:{port}",
            "host": host,
            "port": port,
            "server_name": server_name,
            "tls_detected": False,
            "protocol": protocol,
            "cipher": cipher,
            "certificate": None,
            "probe_error": "no_peer_certificate",
            "raw": {
                "s_client_stdout": completed.stdout.decode(
                    "utf-8", errors="replace"
                )[:100_000],
                "s_client_stderr": completed.stderr.decode(
                    "utf-8", errors="replace"
                )[:100_000],
            },
        }
    certificate_pem = certificate_match.group(0) + "\n"
    decoded = subprocess.run(
        [
            "openssl",
            "x509",
            "-noout",
            "-subject",
            "-issuer",
            "-serial",
            "-dates",
            "-fingerprint",
            "-sha256",
            "-ext",
            "subjectAltName",
        ],
        input=certificate_pem.encode(),
        capture_output=True,
        check=False,
        timeout=timeout_seconds,
    )
    if decoded.returncode != 0:
        raise RuntimeError("OpenSSL could not decode the peer certificate")
    x509_output = decoded.stdout.decode("utf-8", errors="replace")
    protocol, cipher = parse_handshake(combined)
    return {
        "schema": "aired.tls.v1",
        "target": f"{host}:{port}",
        "host": host,
        "port": port,
        "server_name": server_name,
        "tls_detected": True,
        "protocol": protocol,
        "cipher": cipher,
        "certificate": parse_x509_output(x509_output),
        "certificate_pem": certificate_pem,
        "raw": {
            "s_client_stdout": completed.stdout.decode(
                "utf-8", errors="replace"
            )[:100_000],
            "s_client_stderr": completed.stderr.decode(
                "utf-8", errors="replace"
            )[:100_000],
            "x509_stdout": x509_output[:100_000],
        },
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--server-name", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=10)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 1 <= args.timeout_seconds <= 30:
        raise ValueError("timeout_seconds must be between 1 and 30")
    result = inspect_tls(
        args.target,
        server_name=args.server_name,
        timeout_seconds=args.timeout_seconds,
    )
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
