from __future__ import annotations

import argparse
import ipaddress
import json
import socket


def lookup_address(address: str, *, timeout_seconds: int) -> dict[str, object]:
    normalized = str(ipaddress.ip_address(address))
    socket.setdefaulttimeout(timeout_seconds)
    names: list[str] = []
    addresses: list[str] = [normalized]
    lookup_error: str | None = None
    try:
        primary, aliases, resolved = socket.gethostbyaddr(normalized)
        names = list(dict.fromkeys([primary, *aliases]))
        addresses = list(dict.fromkeys([normalized, *resolved]))
    except (socket.herror, socket.gaierror, TimeoutError, OSError) as error:
        lookup_error = type(error).__name__
    return {
        "schema": "aired.dns.v1",
        "address": normalized,
        "names": names,
        "addresses": addresses,
        "lookup_error": lookup_error,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=5)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 1 <= args.timeout_seconds <= 30:
        raise ValueError("timeout_seconds must be between 1 and 30")
    result = lookup_address(args.address, timeout_seconds=args.timeout_seconds)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
