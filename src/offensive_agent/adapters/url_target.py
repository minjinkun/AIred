from __future__ import annotations

from typing import Any
from urllib.parse import SplitResult, urlsplit


def require_http_url(value: str) -> SplitResult:
    if any(ord(character) < 32 for character in value):
        raise ValueError("target URL contains control characters")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"target must be an absolute HTTP URL: {value!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credentials in target URLs are not supported")
    try:
        _ = parsed.port
    except ValueError as error:
        raise ValueError(f"target URL has an invalid port: {value!r}") from error
    return parsed


def endpoint_facts(url: str, **extra: Any) -> dict[str, Any]:
    parsed = require_http_url(url)
    facts: dict[str, Any] = {
        "url": url,
        "scheme": parsed.scheme,
        "host": parsed.hostname,
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "path": parsed.path or "/",
    }
    facts.update({key: value for key, value in extra.items() if value is not None})
    return facts


def service_key_for(facts: dict[str, Any]) -> str:
    return f"service:tcp:{facts['host']}:{facts['port']}"
