from pathlib import Path
import tempfile
import unittest

from offensive_agent.models import (
    Action,
    Artifact,
    JobStatus,
    Mission,
    Objective,
    ObservationEvent,
    Relation,
    ToolJob,
    utc_now,
)
from offensive_agent.planner import ReconPlanner
from offensive_agent.storage import SQLiteStore


class StoragePlannerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.temp.name) / "state.db")
        self.mission = Mission.create(Objective.INFORMATION_THEFT)
        self.store.create_mission(self.mission)

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def _record_action(self, action: Action, job_id: str, evidence_id: str) -> None:
        job = ToolJob(
            job_id=job_id,
            mission_id=self.mission.mission_id,
            capability=action.capability,
            tool_name="fixture",
            action_fingerprint=action.fingerprint,
            target=action.target,
            command=("fixture", action.target),
            status=JobStatus.RUNNING,
            started_at=utc_now(),
        )
        self.store.record_job(job)
        self.store.record_artifact(
            Artifact(
                evidence_id=evidence_id,
                mission_id=self.mission.mission_id,
                job_id=job_id,
                directory=f"/tmp/{evidence_id}",
                stdout_sha256="a",
                stderr_sha256="b",
                manifest_sha256="c",
            )
        )

    def test_planner_advances_from_local_route_to_http_service(self) -> None:
        planner = ReconPlanner()
        first = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(first.capability, "observe_local_network")
        self.assertEqual(first.target, "local")
        self._record_action(first, "job_route", "evidence_route")
        self.store.record_events(
            [
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="ip-route",
                    asset_type="network",
                    asset_key="network:192.0.2.0/24",
                    facts={"cidr": "192.0.2.0/24"},
                    evidence_id="evidence_route",
                )
            ]
        )

        second = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(second.capability, "discover_network")
        self.assertEqual(second.target, "192.0.2.0/24")
        self._record_action(second, "job_discovery", "evidence_discovery")
        self.store.record_events(
            [
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="nmap",
                    asset_type="service",
                    asset_key="service:tcp:192.0.2.15:8080",
                    facts={"host": "192.0.2.15", "port": 8080, "name": "http-proxy"},
                    evidence_id="evidence_discovery",
                    relations=(
                        Relation(
                            "host:192.0.2.15",
                            "exposes",
                            "service:tcp:192.0.2.15:8080",
                        ),
                    ),
                )
            ]
        )

        third = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(third.capability, "fingerprint_http")
        self.assertEqual(third.target, "192.0.2.15:8080")

    def test_asset_projection_merges_evidence(self) -> None:
        planner = ReconPlanner()
        action = planner.next_action(self.store, self.mission.mission_id)
        self._record_action(action, "job_projection", "evidence_1")
        self.store.record_artifact(
            Artifact(
                evidence_id="evidence_2",
                mission_id=self.mission.mission_id,
                job_id="job_projection",
                directory="/tmp/evidence_2",
                stdout_sha256="2",
                stderr_sha256="2",
                manifest_sha256="2",
            )
        )
        for index in (1, 2):
            self.store.record_events(
                [
                    ObservationEvent(
                        mission_id=self.mission.mission_id,
                        source_tool="fixture",
                        asset_type="host",
                        asset_key="host:192.0.2.15",
                        facts={"round": index},
                        evidence_id=f"evidence_{index}",
                    )
                ]
            )
        asset = self.store.list_assets(self.mission.mission_id)[0]
        self.assertEqual(asset["facts"]["round"], 2)
        self.assertEqual(asset["evidence_ids"], ["evidence_1", "evidence_2"])


if __name__ == "__main__":
    unittest.main()
