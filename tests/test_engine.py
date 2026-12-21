from pathlib import Path
import sys
import tempfile
import unittest

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.arena import ArenaStore
from offensive_agent.evidence import EvidenceStore
from offensive_agent.engine import ReconEngine
from offensive_agent.models import (
    Action,
    ArenaPolicy,
    Mission,
    Objective,
    ObservationEvent,
    Relation,
)
from offensive_agent.registry import ToolRegistry
from offensive_agent.recon import ReconScheduler
from offensive_agent.storage import SQLiteStore


class FixedPlanner:
    def __init__(self, action: Action) -> None:
        self.action = action

    def next_action(self, store: SQLiteStore, mission_id: str) -> Action:
        del store, mission_id
        return self.action


class FixtureRouteAdapter(ToolAdapter):
    capability = "observe_local_network"
    tool_name = "fixture-route"
    binary = sys.executable
    scope_required = False

    def build_command(self, action: Action) -> tuple[str, ...]:
        if action.target != "local":
            raise ValueError("route target must be local")
        return (self.binary, "-c", "print('192.0.2.0/24')")

    def parse(
        self,
        *,
        mission_id: str,
        evidence_id: str,
        stdout: bytes,
        stderr: bytes,
    ) -> list[ObservationEvent]:
        del stderr
        cidr = stdout.decode().strip()
        return [
            ObservationEvent(
                mission_id=mission_id,
                source_tool=self.tool_name,
                asset_type="network",
                asset_key=f"network:{cidr}",
                facts={"cidr": cidr, "origin": "local_route_table"},
                evidence_id=evidence_id,
            )
        ]


class FixtureDiscoveryAdapter(ToolAdapter):
    capability = "discover_network"
    tool_name = "fixture-discovery"
    binary = sys.executable

    def build_command(self, action: Action) -> tuple[str, ...]:
        del action
        return (self.binary, "-c", "print('192.0.2.15')")

    def parse(
        self,
        *,
        mission_id: str,
        evidence_id: str,
        stdout: bytes,
        stderr: bytes,
    ) -> list[ObservationEvent]:
        del stderr
        address = stdout.decode().strip()
        host_key = f"host:{address}"
        service_key = f"service:tcp:{address}:8080"
        return [
            ObservationEvent(
                mission_id=mission_id,
                source_tool=self.tool_name,
                asset_type="host",
                asset_key=host_key,
                facts={"address": address, "state": "up"},
                evidence_id=evidence_id,
            ),
            ObservationEvent(
                mission_id=mission_id,
                source_tool=self.tool_name,
                asset_type="service",
                asset_key=service_key,
                facts={"host": address, "port": 8080, "name": "http-proxy"},
                evidence_id=evidence_id,
                relations=(Relation(host_key, "exposes", service_key),),
            ),
        ]


class FixtureHttpAdapter(ToolAdapter):
    capability = "fingerprint_http"
    tool_name = "fixture-http"
    binary = sys.executable

    def build_command(self, action: Action) -> tuple[str, ...]:
        return (self.binary, "-c", f"print('http://{action.target}')")

    def parse(
        self,
        *,
        mission_id: str,
        evidence_id: str,
        stdout: bytes,
        stderr: bytes,
    ) -> list[ObservationEvent]:
        del stderr
        url = stdout.decode().strip()
        service_key = "service:tcp:192.0.2.15:8080"
        endpoint_key = f"endpoint:{url}"
        return [
            ObservationEvent(
                mission_id=mission_id,
                source_tool=self.tool_name,
                asset_type="endpoint",
                asset_key=endpoint_key,
                facts={"url": url, "host": "192.0.2.15", "port": 8080},
                evidence_id=evidence_id,
                relations=(Relation(service_key, "serves", endpoint_key),),
            )
        ]


class EngineIntegrationTest(unittest.TestCase):
    def test_executes_observe_discover_fingerprint_cycle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                SQLiteStore(root / "state.db") as store,
                ArenaStore(root / "arena.db") as arena_store,
            ):
                mission = Mission.create(Objective.INFORMATION_THEFT)
                policy = ArenaPolicy(
                    mission_id=mission.mission_id,
                    allowed_targets=("192.0.2.0/24",),
                    max_tool_runs=3,
                )
                store.create_mission(mission)
                arena_store.configure(policy)
                registry = ToolRegistry(
                    [
                        FixtureRouteAdapter(),
                        FixtureDiscoveryAdapter(),
                        FixtureHttpAdapter(),
                    ]
                )
                engine = ReconEngine(
                    store=store,
                    arena_store=arena_store,
                    evidence_store=EvidenceStore(root / "artifacts"),
                    registry=registry,
                    recon_scheduler=ReconScheduler(registry),
                )

                route = engine.step(mission.mission_id)
                self.assertEqual(route.state, "succeeded")
                self.assertEqual(route.action.capability, "observe_local_network")
                self.assertEqual(route.event_count, 1)
                self.assertIsNotNone(route.intent_id)

                discovery = engine.step(mission.mission_id)
                self.assertEqual(discovery.state, "succeeded")
                self.assertEqual(discovery.event_count, 2)
                evidence_directory = (
                    root / "artifacts" / mission.mission_id / discovery.job_id
                )
                self.assertTrue(any(evidence_directory.glob("*/manifest.json")))

                fingerprint = engine.step(mission.mission_id)
                self.assertEqual(fingerprint.state, "succeeded")
                self.assertEqual(fingerprint.action.capability, "fingerprint_http")
                self.assertEqual(fingerprint.event_count, 1)
                endpoint = store.list_assets(mission.mission_id, "endpoint")[0]
                self.assertEqual(
                    endpoint["asset_key"], "endpoint:http://192.0.2.15:8080"
                )

                complete = engine.step(mission.mission_id)
                self.assertEqual(complete.state, "complete")
                intents = store.list_recon_intents(mission.mission_id)
                self.assertEqual(len(intents), 3)
                self.assertEqual({item["status"] for item in intents}, {"completed"})
                coverage = store.list_coverage(mission.mission_id)
                self.assertEqual(len(coverage), 3)
                self.assertEqual({item["state"] for item in coverage}, {"complete"})
                self.assertTrue(all(item["evidence_ids"] for item in coverage))

    def test_scope_rejection_runs_no_tool_and_reveals_no_policy_value(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                SQLiteStore(root / "state.db") as store,
                ArenaStore(root / "arena.db") as arena_store,
            ):
                mission = Mission.create(Objective.INFORMATION_THEFT)
                store.create_mission(mission)
                arena_store.configure(
                    ArenaPolicy(
                        mission_id=mission.mission_id,
                        allowed_targets=("192.0.2.0/24",),
                    )
                )
                engine = ReconEngine(
                    store=store,
                    arena_store=arena_store,
                    evidence_store=EvidenceStore(root / "artifacts"),
                    registry=ToolRegistry([FixtureDiscoveryAdapter()]),
                    planner=FixedPlanner(
                        Action("discover_network", "198.51.100.0/24")
                    ),
                )
                result = engine.step(mission.mission_id)
                self.assertEqual(result.state, "scope_rejected")
                self.assertEqual(store.count_jobs(mission.mission_id), 0)
                self.assertEqual(store.count_attempts(mission.mission_id), 1)
                self.assertNotIn("192.0.2.0/24", result.message)

    def test_blocked_coverage_is_not_reported_as_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                SQLiteStore(root / "state.db") as store,
                ArenaStore(root / "arena.db") as arena_store,
            ):
                mission = Mission.create(Objective.INFORMATION_THEFT)
                store.create_mission(mission)
                arena_store.configure(
                    ArenaPolicy(
                        mission_id=mission.mission_id,
                        allowed_targets=("198.51.100.0/24",),
                    )
                )
                registry = ToolRegistry(
                    [FixtureRouteAdapter(), FixtureDiscoveryAdapter()]
                )
                engine = ReconEngine(
                    store=store,
                    arena_store=arena_store,
                    evidence_store=EvidenceStore(root / "artifacts"),
                    registry=registry,
                    recon_scheduler=ReconScheduler(registry),
                )

                self.assertEqual(engine.step(mission.mission_id).state, "succeeded")
                self.assertEqual(
                    engine.step(mission.mission_id).state, "scope_rejected"
                )
                incomplete = engine.step(mission.mission_id)
                self.assertEqual(incomplete.state, "recon_incomplete")
                self.assertEqual(
                    store.get_mission(mission.mission_id).status.value, "blocked"
                )


if __name__ == "__main__":
    unittest.main()
