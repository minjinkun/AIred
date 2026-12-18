from pathlib import Path
import sys
import tempfile
import unittest

from offensive_agent.adapters.base import ToolAdapter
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
from offensive_agent.storage import SQLiteStore


class FixtureDiscoveryAdapter(ToolAdapter):
    capability = "discover_network"
    tool_name = "fixture-discovery"
    binary = sys.executable

    def build_command(self, action: Action) -> tuple[str, ...]:
        del action
        return (self.binary, "-c", "print('10.20.0.15')")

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
        service_key = "service:tcp:10.20.0.15:8080"
        endpoint_key = f"endpoint:{url}"
        return [
            ObservationEvent(
                mission_id=mission_id,
                source_tool=self.tool_name,
                asset_type="endpoint",
                asset_key=endpoint_key,
                facts={"url": url, "host": "10.20.0.15", "port": 8080},
                evidence_id=evidence_id,
                relations=(Relation(service_key, "serves", endpoint_key),),
            )
        ]


class EngineIntegrationTest(unittest.TestCase):
    def test_executes_evidence_event_and_projection_cycle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with SQLiteStore(root / "state.db") as store:
                mission = Mission.create(Objective.INFORMATION_THEFT)
                policy = ArenaPolicy(
                    mission_id=mission.mission_id,
                    seed_targets=("10.20.0.0/24",),
                    allowed_targets=("10.20.0.0/24",),
                    max_tool_runs=2,
                )
                store.create_mission(mission, policy)
                engine = ReconEngine(
                    store=store,
                    evidence_store=EvidenceStore(root / "artifacts"),
                    registry=ToolRegistry(
                        [FixtureDiscoveryAdapter(), FixtureHttpAdapter()]
                    ),
                )
                discovery = engine.step(mission.mission_id)
                self.assertEqual(discovery.state, "succeeded")
                self.assertEqual(discovery.event_count, 2)
                assets = store.list_assets(mission.mission_id)
                self.assertEqual(assets[0]["asset_key"], "host:10.20.0.15")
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
                    endpoint["asset_key"], "endpoint:http://10.20.0.15:8080"
                )

                complete = engine.step(mission.mission_id)
                self.assertEqual(complete.state, "complete")


if __name__ == "__main__":
    unittest.main()
