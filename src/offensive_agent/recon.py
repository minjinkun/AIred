from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from offensive_agent.models import Action, ReconIntent
from offensive_agent.planner import (
    HTTP_PORTS,
    HTTP_SERVICE_NAMES,
    TLS_PORTS,
    TLS_SERVICE_NAMES,
)
from offensive_agent.registry import ToolRegistry
from offensive_agent.storage import SQLiteStore


class ReconScheduler:
    """Projects observed assets into durable, evidence-oriented recon intents."""

    def __init__(self, registry: ToolRegistry) -> None:
        self.registry = registry

    def refresh(self, store: SQLiteStore, mission_id: str) -> int:
        available = {
            item["capability"]
            for item in self.registry.planner_capabilities(available_only=True)
        }
        candidates: list[ReconIntent] = []

        if "observe_local_network" in available:
            self._append(
                candidates,
                store,
                ReconIntent.create(
                    mission_id=mission_id,
                    asset_key="local:network",
                    facet="local_routes",
                    action=Action(
                        capability="observe_local_network",
                        target="local",
                        rationale="실행 위치의 IPv4 route와 직접 연결된 network를 관측한다.",
                    ),
                    expected_asset_types=("route", "network"),
                    priority=100,
                ),
            )

        local_assets_observed = bool(
            store.list_assets(mission_id, "route")
            or store.list_assets(mission_id, "network")
        )
        if "observe_neighbors" in available and local_assets_observed:
            self._append(
                candidates,
                store,
                ReconIntent.create(
                    mission_id=mission_id,
                    asset_key="local:network",
                    facet="neighbor_cache",
                    action=Action(
                        capability="observe_neighbors",
                        target="local",
                        rationale=(
                            "route 관측 뒤 IPv4 neighbor cache에서 직접 통신한 host와 "
                            "link-layer 단서를 확인한다."
                        ),
                    ),
                    expected_asset_types=("neighbor", "host"),
                    priority=98,
                ),
            )

        if "discover_network" in available:
            for asset in store.list_assets(mission_id, "network"):
                target = str(asset["facts"].get("cidr", ""))
                if not target:
                    continue
                self._append(
                    candidates,
                    store,
                    ReconIntent.create(
                        mission_id=mission_id,
                        asset_key=asset["asset_key"],
                        facet="host_and_service_discovery",
                        action=Action(
                            capability="discover_network",
                            target=target,
                            parameters={"timing": "T3", "top_ports": 100},
                            rationale=(
                                "관측된 network에서 host와 common open TCP port를 넓게 "
                                "확인한다."
                            ),
                        ),
                        expected_asset_types=("host", "service"),
                        priority=90,
                    ),
                )

        for asset in store.list_assets(mission_id, "host"):
            address = str(asset["facts"].get("address", ""))
            if not address:
                continue
            host_intents = (
                (
                    "scan_host_ports",
                    "full_tcp_port_discovery",
                    {"timing": "T3"},
                    ("host", "service"),
                    88,
                    "관측된 host의 전체 TCP port 범위에서 추가 service를 찾는다.",
                ),
                (
                    "resolve_reverse_dns",
                    "reverse_dns",
                    {"timeout_seconds": 5},
                    ("hostname",),
                    86,
                    "관측된 IP의 PTR 이름과 hostname 단서를 확인한다.",
                ),
            )
            for capability, facet, parameters, expected, priority, rationale in host_intents:
                if capability not in available:
                    continue
                self._append(
                    candidates,
                    store,
                    ReconIntent.create(
                        mission_id=mission_id,
                        asset_key=asset["asset_key"],
                        facet=facet,
                        action=Action(
                            capability=capability,
                            target=address,
                            parameters=parameters,
                            rationale=rationale,
                        ),
                        expected_asset_types=expected,
                        priority=priority,
                    ),
                )

        if "fingerprint_service" in available:
            for asset in store.list_assets(mission_id, "service"):
                facts = asset["facts"]
                host = facts.get("host")
                port = facts.get("port")
                if not host or port is None:
                    continue
                self._append(
                    candidates,
                    store,
                    ReconIntent.create(
                        mission_id=mission_id,
                        asset_key=asset["asset_key"],
                        facet="service_fingerprint",
                        action=Action(
                            capability="fingerprint_service",
                            target=f"{host}:{port}",
                            parameters={"timing": "T3", "version_intensity": 7},
                            rationale=(
                                "관측된 open TCP service의 protocol, product, version을 "
                                "정밀 식별한다."
                            ),
                        ),
                        expected_asset_types=("host", "service"),
                        priority=84,
                    ),
                )

        if "inspect_tls" in available:
            for asset in store.list_assets(mission_id, "service"):
                facts = asset["facts"]
                if not self._looks_like_tls(facts):
                    continue
                host = facts.get("host")
                port = facts.get("port")
                if not host or port is None:
                    continue
                self._append(
                    candidates,
                    store,
                    ReconIntent.create(
                        mission_id=mission_id,
                        asset_key=asset["asset_key"],
                        facet="tls_certificate",
                        action=Action(
                            capability="inspect_tls",
                            target=f"{host}:{port}",
                            parameters={
                                "server_name": str(host),
                                "timeout_seconds": 10,
                            },
                            rationale=(
                                "관측된 TLS 후보 service의 protocol, cipher, certificate, "
                                "SAN을 확인한다."
                            ),
                        ),
                        expected_asset_types=(
                            "service",
                            "certificate",
                            "hostname",
                            "hostname_pattern",
                        ),
                        priority=82,
                    ),
                )

        if "fingerprint_http" in available:
            for asset in store.list_assets(mission_id, "service"):
                facts = asset["facts"]
                if not self._looks_like_http(facts):
                    continue
                host = facts.get("host")
                port = facts.get("port")
                if not host or port is None:
                    continue
                self._append(
                    candidates,
                    store,
                    ReconIntent.create(
                        mission_id=mission_id,
                        asset_key=asset["asset_key"],
                        facet="http_fingerprint",
                        action=Action(
                            capability="fingerprint_http",
                            target=f"{host}:{port}",
                            rationale=(
                                "관측된 HTTP 후보 service의 scheme, status, title, "
                                "technology를 확인한다."
                            ),
                        ),
                        expected_asset_types=("endpoint",),
                        priority=80,
                    ),
                )

        for asset in self._surface_roots(store.list_assets(mission_id, "endpoint")):
            url = str(asset["facts"]["url"])
            deep_intents = (
                (
                    "crawl_http",
                    "linked_routes_and_javascript",
                    {"depth": 3, "rate": 20, "max_pages": 300, "javascript": True},
                    ("endpoint",),
                    72,
                    "동일 host의 link, JavaScript route, robots와 sitemap을 수집한다.",
                ),
                (
                    "browse_http",
                    "browser_rendered_surface",
                    {
                        "operation": "navigate",
                        "session": "anonymous",
                        "timeout_seconds": 15,
                        "settle_ms": 1000,
                        "wait_until": "domcontentloaded",
                    },
                    ("browser_session", "endpoint", "form"),
                    70,
                    "JavaScript를 실행해 DOM, form, fetch/XHR surface를 관측한다.",
                ),
                (
                    "enumerate_http_content",
                    "common_content_paths",
                    {"rate": 20, "timeout": 10},
                    ("endpoint",),
                    64,
                    "관측된 HTTP surface 아래의 common content path를 확인한다.",
                ),
                (
                    "scan_http_templates",
                    "non_intrusive_template_hypotheses",
                    {"rate": 20, "severity": "info,low,medium,high,critical"},
                    ("finding",),
                    56,
                    "비침투형 template match를 검증 전 공격 가설로 수집한다.",
                ),
            )
            for capability, facet, parameters, expected, priority, rationale in deep_intents:
                if capability not in available:
                    continue
                self._append(
                    candidates,
                    store,
                    ReconIntent.create(
                        mission_id=mission_id,
                        asset_key=asset["asset_key"],
                        facet=facet,
                        action=Action(
                            capability=capability,
                            target=url,
                            parameters=parameters,
                            rationale=rationale,
                        ),
                        expected_asset_types=expected,
                        priority=priority,
                    ),
                )

        return store.enqueue_recon_intents(candidates)

    @staticmethod
    def _append(
        candidates: list[ReconIntent],
        store: SQLiteStore,
        intent: ReconIntent,
    ) -> None:
        if not store.has_action(intent.mission_id, intent.action.fingerprint):
            candidates.append(intent)

    @staticmethod
    def _looks_like_http(facts: dict[str, object]) -> bool:
        name = str(facts.get("name", "")).lower()
        tunnel = str(facts.get("tunnel", "")).lower()
        port = int(facts.get("port", 0))
        return name in HTTP_SERVICE_NAMES or port in HTTP_PORTS or (
            tunnel == "ssl" and name == "http"
        )

    @staticmethod
    def _looks_like_tls(facts: dict[str, object]) -> bool:
        name = str(facts.get("name", "")).lower()
        tunnel = str(facts.get("tunnel", "")).lower()
        port = int(facts.get("port", 0))
        return tunnel == "ssl" or name in TLS_SERVICE_NAMES or port in TLS_PORTS

    @staticmethod
    def _surface_roots(
        endpoints: Iterable[dict[str, object]],
    ) -> list[dict[str, object]]:
        roots: dict[str, tuple[tuple[int, int, str], dict[str, object]]] = {}
        for asset in endpoints:
            facts = asset.get("facts")
            if not isinstance(facts, dict):
                continue
            url = facts.get("url")
            if not isinstance(url, str):
                continue
            try:
                parsed = urlsplit(url)
            except ValueError:
                continue
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                continue
            origin = f"{parsed.scheme}://{parsed.netloc}"
            path = parsed.path or "/"
            rank = (path.count("/"), len(path), url)
            current = roots.get(origin)
            if current is None or rank < current[0]:
                roots[origin] = (rank, asset)
        return [item[1] for _, item in sorted(roots.items())]
