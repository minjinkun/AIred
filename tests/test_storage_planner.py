from pathlib import Path
import tempfile
import unittest

from offensive_agent.evidence import EvidenceStore
from offensive_agent.models import (
    Action,
    ArenaPolicy,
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
        self.policy = ArenaPolicy(
            mission_id=self.mission.mission_id,
            seed_targets=("192.0.2.0/24",),
            allowed_targets=("192.0.2.0/24",),
        )
        self.store.create_mission(self.mission, self.policy)

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def test_planner_advances_from_seed_to_http_service(self) -> None:
        planner = ReconPlanner()
        first = planner.next_action(self.store, self.mission.mission_id, self.policy)
        self.assertEqual(first.capability, "discover_network")

        job = ToolJob(
            job_id="job_1",
            mission_id=self.mission.mission_id,
            capability=first.capability,
            tool_name="nmap",
            action_fingerprint=first.fingerprint,
            target=first.target,
            command=("nmap", first.target),
            status=JobStatus.RUNNING,
            started_at=utc_now(),
        )
        self.store.record_job(job)
        artifact = Artifact(
            evidence_id="evidence_1",
            mission_id=self.mission.mission_id,
            job_id=job.job_id,
            directory="/tmp/evidence_1",
            stdout_sha256="a",
            stderr_sha256="b",
            manifest_sha256="c",
        )
        self.store.record_artifact(artifact)
        self.store.record_events(
            [
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="nmap",
                    asset_type="service",
                    asset_key="service:tcp:192.0.2.15:8080",
                    facts={"host": "192.0.2.15", "port": 8080, "name": "http-proxy"},
                    evidence_id=artifact.evidence_id,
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

        second = planner.next_action(self.store, self.mission.mission_id, self.policy)
        self.assertEqual(second.capability, "fingerprint_http")
        self.assertEqual(second.target, "192.0.2.15:8080")

    def test_asset_projection_merges_evidence(self) -> None:
        job = ToolJob(
            job_id="job_projection",
            mission_id=self.mission.mission_id,
            capability="test",
            tool_name="fixture",
            action_fingerprint="fingerprint",
            target="192.0.2.15",
            command=("fixture",),
            status=JobStatus.RUNNING,
            started_at=utc_now(),
        )
        self.store.record_job(job)
        for index in (1, 2):
            artifact = Artifact(
                evidence_id=f"evidence_{index}",
                mission_id=self.mission.mission_id,
                job_id=job.job_id,
                directory=f"/tmp/evidence_{index}",
                stdout_sha256=str(index),
                stderr_sha256=str(index),
                manifest_sha256=str(index),
            )
            self.store.record_artifact(artifact)
            self.store.record_events(
                [
                    ObservationEvent(
                        mission_id=self.mission.mission_id,
                        source_tool="fixture",
                        asset_type="host",
                        asset_key="host:192.0.2.15",
                        facts={"round": index},
                        evidence_id=artifact.evidence_id,
                    )
                ]
            )
        asset = self.store.list_assets(self.mission.mission_id)[0]
        self.assertEqual(asset["facts"]["round"], 2)
        self.assertEqual(asset["evidence_ids"], ["evidence_1", "evidence_2"])


if __name__ == "__main__":
    unittest.main()
