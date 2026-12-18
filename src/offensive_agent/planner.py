from __future__ import annotations

from offensive_agent.models import Action, ArenaPolicy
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


class ReconPlanner:
    """Deterministic frontier planner used to validate the V1 control loop."""

    def next_action(
        self, store: SQLiteStore, mission_id: str, policy: ArenaPolicy
    ) -> Action | None:
        for target in policy.seed_targets:
            action = Action(
                capability="discover_network",
                target=target,
                parameters={"timing": "T3", "top_ports": 1000},
                rationale="Arena가 제공한 시작점에서 호스트와 서비스를 발견한다.",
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
