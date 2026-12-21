#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import tarfile
import tempfile
from urllib.request import Request, urlopen
import zipfile


TOOLS = ("httpx", "katana", "ffuf", "nuclei")
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    return parser.parse_args()


def download(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "AIred-tool-installer"})
    with urlopen(request, timeout=120) as response:
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_ARCHIVE_BYTES:
            raise RuntimeError("tool archive exceeds the download size limit")
        payload = response.read(MAX_ARCHIVE_BYTES + 1)
        if len(payload) > MAX_ARCHIVE_BYTES:
            raise RuntimeError("tool archive exceeds the download size limit")
        return payload


def extract_member(payload: bytes, archive: str, member: str) -> bytes:
    if archive == "zip":
        with zipfile.ZipFile(io.BytesIO(payload)) as bundle:
            return bundle.read(member)
    if archive == "tar.gz":
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as bundle:
            extracted = bundle.extractfile(member)
            if extracted is None:
                raise ValueError(f"archive member is not a file: {member}")
            return extracted.read()
    raise ValueError(f"unsupported archive type: {archive}")


def atomic_install(destination: Path, payload: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=destination.parent, prefix=f".{destination.name}."
    )
    temporary_path = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o755)
        with os.fdopen(descriptor, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, destination)
        destination.chmod(0o755)
    finally:
        temporary_path.unlink(missing_ok=True)


def main() -> int:
    args = parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("release installer currently supports Linux x86_64 only")
    lock = json.loads(args.lock.read_text(encoding="utf-8"))
    for name in TOOLS:
        record = lock[name]
        archive_payload = download(record["url"])
        actual_hash = hashlib.sha256(archive_payload).hexdigest()
        if actual_hash != record["sha256"]:
            raise RuntimeError(f"{name} archive SHA-256 mismatch: {actual_hash}")
        binary = extract_member(
            archive_payload,
            record["archive"],
            record["archive_member"],
        )
        atomic_install(args.destination / name, binary)
        print(f"installed {name} {record['version']} ({actual_hash})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
