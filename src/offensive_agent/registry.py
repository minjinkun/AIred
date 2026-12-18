from __future__ import annotations

from offensive_agent.adapters.base import ToolAdapter


class ToolRegistry:
    def __init__(self, adapters: list[ToolAdapter] | None = None) -> None:
        self._adapters: dict[str, ToolAdapter] = {}
        for adapter in adapters or []:
            self.register(adapter)

    def register(self, adapter: ToolAdapter) -> None:
        if adapter.capability in self._adapters:
            raise ValueError(f"capability already registered: {adapter.capability}")
        self._adapters[adapter.capability] = adapter

    def get(self, capability: str) -> ToolAdapter:
        try:
            return self._adapters[capability]
        except KeyError:
            raise KeyError(f"no adapter for capability: {capability}") from None

    def capabilities(self) -> list[dict[str, object]]:
        result: list[dict[str, object]] = []
        for capability, adapter in sorted(self._adapters.items()):
            available = adapter.available()
            result.append(
                {
                    "capability": capability,
                    "tool": adapter.tool_name,
                    "binary": adapter.binary,
                    "available": available,
                    "reason": None if available else adapter.availability_reason(),
                }
            )
        return result

    def planner_capabilities(self, *, available_only: bool = True) -> list[dict[str, object]]:
        result: list[dict[str, object]] = []
        for capability, adapter in sorted(self._adapters.items()):
            if available_only and not adapter.available():
                continue
            result.append(
                {
                    "capability": capability,
                    "description": adapter.description,
                    "parameters": adapter.parameter_schema,
                }
            )
        return result
