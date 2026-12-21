from __future__ import annotations

from typing import Protocol

from offensive_agent.models import Action, ReconIntentStatus
from offensive_agent.storage import SQLiteStore


HTTP_SERVICE_NAMES = {
    "http",
    "https",
    "http-alt",
    "https-alt",
    "ssl/http",
    "www",
}
HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000}
TLS_SERVICE_NAMES = {
    "https",
    "https-alt",
    "ssl/http",
    "imaps",
    "pop3s",
    "ldaps",
    "smtps",
}
TLS_PORTS = {443, 465, 636, 853, 989, 990, 992, 993, 995, 8443, 9443, 10443}


class Planner(Protocol):
    def next_action(self, store: SQLiteStore, mission_id: str) -> Action | None: ...


class ReconPlanner:
    """Deterministic frontier planner used to validate the V1 control loop."""

    def next_action(self, store: SQLiteStore, mission_id: str) -> Action | None:
        pending = store.list_recon_intents(
            mission_id, status=ReconIntentStatus.PENDING
        )
        if pending:
            selected = pending[0]
            return Action(
                capability=selected["capability"],
                target=selected["target"],
                parameters=selected["parameters"],
                rationale=selected["rationale"],
            )
        if store.list_recon_intents(mission_id):
            return None

        local_observation = Action(
            capability="observe_local_network",
            target="local",
            rationale="실행 환경에서 직접 관측 가능한 IPv4 경로를 확인한다.",
        )
        if not store.has_action(mission_id, local_observation.fingerprint):
            return local_observation

        for asset in store.list_assets(mission_id, "network"):
            target = str(asset["facts"]["cidr"])
            action = Action(
                capability="discover_network",
                target=target,
                parameters={"timing": "T3", "top_ports": 1000},
                rationale="로컬 경로에서 관측한 네트워크의 호스트와 서비스를 확인한다.",
            )
            if not store.has_action(mission_id, action.fingerprint):
                return action

        for asset in store.list_assets(mission_id, "service"):
            facts = asset["facts"]
            if not self._looks_like_http(facts):
                continue
            host = str(facts["host"])
            port = int(facts["port"])
            target = f"{host}:{port}"
            action = Action(
                capability="fingerprint_http",
                target=target,
                rationale="관측된 웹 서비스의 프로토콜과 엔드포인트를 확인한다.",
            )
            if not store.has_action(mission_id, action.fingerprint):
                return action
        return None

    @staticmethod
    def _looks_like_http(facts: dict[str, object]) -> bool:
        name = str(facts.get("name", "")).lower()
        tunnel = str(facts.get("tunnel", "")).lower()
        port = int(facts.get("port", 0))
        return name in HTTP_SERVICE_NAMES or port in HTTP_PORTS or (
            tunnel == "ssl" and name == "http"
        )
