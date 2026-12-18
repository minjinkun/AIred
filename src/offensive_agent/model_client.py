from __future__ import annotations

import json
from typing import Protocol
from urllib import error, request


class ChatClient(Protocol):
    def complete(self, messages: list[dict[str, str]]) -> str: ...


class OpenAICompatibleClient:
    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout_seconds: int = 120,
        max_response_bytes: int = 1024 * 1024,
    ) -> None:
        if not base_url:
            raise ValueError("model base URL is required")
        if not model:
            raise ValueError("model name is required")
        self.endpoint = f"{base_url.rstrip('/')}/chat/completions"
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes

    def complete(self, messages: list[dict[str, str]]) -> str:
        payload = json.dumps(
            {
                "model": self.model,
                "messages": messages,
                "temperature": 0,
                "response_format": {"type": "json_object"},
            }
        ).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        http_request = request.Request(
            self.endpoint,
            data=payload,
            headers=headers,
            method="POST",
        )
        try:
            with request.urlopen(http_request, timeout=self.timeout_seconds) as response:
                body = response.read(self.max_response_bytes + 1)
                if len(body) > self.max_response_bytes:
                    raise RuntimeError("model endpoint response exceeded size limit")
                decoded = json.loads(body)
        except error.HTTPError as exc:
            body = exc.read(2048).decode("utf-8", errors="replace")
            raise RuntimeError(
                f"model endpoint returned HTTP {exc.code}: {body}"
            ) from exc
        except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"model endpoint request failed: {exc}") from exc
        try:
            content = decoded["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError("model endpoint returned an unexpected response") from exc
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("model endpoint returned empty content")
        return content
