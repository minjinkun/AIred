from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from urllib.parse import urlsplit

from offensive_agent.models import Action, ArenaPolicy


class ScopeViolation(ValueError):
    pass


class BudgetExceeded(RuntimeError):
    pass


def _strip_target(value: str) -> str:
    candidate = value.strip()
    if "://" in candidate:
        parsed = urlsplit(candidate)
        if not parsed.hostname:
            raise ScopeViolation(f"target has no hostname: {value!r}")
        return parsed.hostname
    if candidate.startswith("[") and "]" in candidate:
        return candidate[1 : candidate.index("]")]
    if candidate.count(":") == 1:
        host, port = candidate.rsplit(":", 1)
        if port.isdigit():
            return host
    return candidate


@dataclass(frozen=True)
class _ScopeEntry:
    raw: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    hostname: str | None


class ScopeGuard:
    def __init__(self, allowed_targets: tuple[str, ...]) -> None:
        self._entries = tuple(self._parse_entry(item) for item in allowed_targets)

    @staticmethod
    def _parse_entry(raw: str) -> _ScopeEntry:
        candidate = _strip_target(raw)
        try:
            network = ipaddress.ip_network(candidate, strict=False)
            return _ScopeEntry(raw=raw, network=network, hostname=None)
        except ValueError:
            if not candidate or any(char.isspace() for char in candidate):
                raise ScopeViolation(f"invalid scope entry: {raw!r}") from None
            return _ScopeEntry(raw=raw, network=None, hostname=candidate.lower().rstrip("."))

    def validate(self, target: str) -> None:
        candidate = _strip_target(target)
        try:
            requested_network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            requested_network = None

        if requested_network is not None:
            for entry in self._entries:
                if entry.network and requested_network.version == entry.network.version:
                    if requested_network.subnet_of(entry.network):
                        return
            raise ScopeViolation(f"target outside allowed scope: {target}")

        normalized = candidate.lower().rstrip(".")
        for entry in self._entries:
            if entry.hostname and normalized == entry.hostname:
                return
        raise ScopeViolation(f"target outside allowed scope: {target}")

    def validate_action(self, action: Action) -> None:
        self.validate(action.target)


class BudgetGuard:
    def __init__(self, store: object) -> None:
        self._store = store

    def validate(self, policy: ArenaPolicy) -> None:
        count_jobs = getattr(self._store, "count_jobs")
        if count_jobs(policy.mission_id) >= policy.max_tool_runs:
            raise BudgetExceeded(
                f"tool-run budget exhausted ({policy.max_tool_runs} runs)"
            )
