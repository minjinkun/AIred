from pathlib import Path
import sys
import tempfile
import unittest

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.models import (
    Action,
    Artifact,
    JobStatus,
    Mission,
    Objective,
    ObservationEvent,
    ReconIntent,
    ReconIntentStatus,
    ToolJob,
    utc_now,
)
from offensive_agent.recon import ReconScheduler
from offensive_agent.registry import ToolRegistry
from offensive_agent.storage import SQLiteStore


class AvailableAdapter(ToolAdapter):
    binary = sys.executable

    def __init__(self, capability: str) -> None:
        self.capability = capability
        self.tool_name = capability

    def build_command(self, action: Action) -> tuple[str, ...]:
        return (self.binary, "-c", "pass", action.target)

    def parse(
        self,
        *,
        mission_id: str,
        evidence_id: str,
        stdout: bytes,
        stderr: bytes,
    ) -> list[ObservationEvent]:
        return []


class ReconSchedulerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.temp.name) / "state.db")
        self.mission = Mission.create(Objective.INFORMATION_THEFT)
        self.store.create_mission(self.mission)
        self.registry = ToolRegistry(
            [
                AvailableAdapter(capability)
                for capability in (
                    "observe_local_network",
                    "observe_neighbors",
                    "discover_network",
                    "scan_host_ports",
                    "resolve_reverse_dns",
                    "fingerprint_service",
                    "inspect_tls",
                    "fingerprint_http",
                    "crawl_http",
                    "browse_http",
                    "enumerate_http_content",
                    "scan_http_templates",
                )
            ]
        )

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def _record_surface(self) -> None:
        action = Action("fixture", "local")
        job = ToolJob(
            job_id="job_surface",
            mission_id=self.mission.mission_id,
            capability="fixture",
            tool_name="fixture",
            action_fingerprint=action.fingerprint,
            target="local",
            command=("fixture",),
            status=JobStatus.SUCCEEDED,
            started_at=utc_now(),
        )
        self.store.record_job(job)
        self.store.record_artifact(
            Artifact(
                evidence_id="evidence_surface",
                mission_id=self.mission.mission_id,
                job_id=job.job_id,
                directory="/tmp/evidence_surface",
                stdout_sha256="a",
                stderr_sha256="b",
                manifest_sha256="c",
            )
        )
        self.store.record_events(
            [
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="fixture",
                    asset_type="network",
                    asset_key="network:192.0.2.0/24",
                    facts={"cidr": "192.0.2.0/24"},
                    evidence_id="evidence_surface",
                ),
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="fixture",
                    asset_type="host",
                    asset_key="host:192.0.2.15",
                    facts={"address": "192.0.2.15", "state": "up"},
                    evidence_id="evidence_surface",
                ),
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="fixture",
                    asset_type="service",
                    asset_key="service:tcp:192.0.2.15:8080",
                    facts={"host": "192.0.2.15", "port": 8080, "name": "http"},
                    evidence_id="evidence_surface",
                ),
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="fixture",
                    asset_type="service",
                    asset_key="service:tcp:192.0.2.15:443",
                    facts={
                        "host": "192.0.2.15",
                        "port": 443,
                        "name": "https",
                        "tunnel": "ssl",
                    },
                    evidence_id="evidence_surface",
                ),
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="fixture",
                    asset_type="endpoint",
                    asset_key="endpoint:http://192.0.2.15:8080/",
                    facts={"url": "http://192.0.2.15:8080/"},
                    evidence_id="evidence_surface",
                ),
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="fixture",
                    asset_type="endpoint",
                    asset_key="endpoint:http://192.0.2.15:8080/api/products",
                    facts={"url": "http://192.0.2.15:8080/api/products"},
                    evidence_id="evidence_surface",
                ),
            ]
        )

    def test_scheduler_is_idempotent_and_deep_scans_one_root_per_origin(self) -> None:
        self._record_surface()
        scheduler = ReconScheduler(self.registry)
        self.assertEqual(scheduler.refresh(self.store, self.mission.mission_id), 14)
        self.assertEqual(scheduler.refresh(self.store, self.mission.mission_id), 0)
        intents = self.store.list_recon_intents(self.mission.mission_id)
        self.assertEqual(len(intents), 14)
        self.assertEqual(
            {
                item["facet"]
                for item in intents
                if item["asset_key"] == "host:192.0.2.15"
            },
            {"full_tcp_port_discovery", "reverse_dns"},
        )
        tls_intent = next(
            item for item in intents if item["capability"] == "inspect_tls"
        )
        self.assertEqual(tls_intent["target"], "192.0.2.15:443")
        self.assertEqual(tls_intent["facet"], "tls_certificate")
        deep = [
            item
            for item in intents
            if item["capability"]
            in {
                "crawl_http",
                "browse_http",
                "enumerate_http_content",
                "scan_http_templates",
            }
        ]
        self.assertEqual(len(deep), 4)
        self.assertEqual(
            {item["target"] for item in deep}, {"http://192.0.2.15:8080/"}
        )

    def test_neighbor_observation_waits_for_route_or_network_evidence(self) -> None:
        scheduler = ReconScheduler(self.registry)
        self.assertEqual(scheduler.refresh(self.store, self.mission.mission_id), 1)
        initial = self.store.list_recon_intents(self.mission.mission_id)
        self.assertEqual(
            [item["capability"] for item in initial], ["observe_local_network"]
        )
        self._record_surface()
        self.assertEqual(scheduler.refresh(self.store, self.mission.mission_id), 13)
        pending = self.store.list_recon_intents(self.mission.mission_id)
        self.assertIn("observe_neighbors", {item["capability"] for item in pending})

    def test_worker_lease_blocks_race_and_can_be_reclaimed_after_expiry(self) -> None:
        action = Action("observe_local_network", "local")
        intent = ReconIntent.create(
            mission_id=self.mission.mission_id,
            asset_key="local:network",
            facet="local_routes",
            action=action,
            expected_asset_types=("route", "network"),
            priority=100,
        )
        self.assertEqual(self.store.enqueue_recon_intents([intent]), 1)
        claimed, exists = self.store.claim_recon_intent(
            self.mission.mission_id,
            action.fingerprint,
            worker_id="worker_a",
            now="2026-01-01T00:00:00+00:00",
            lease_expires_at="2026-01-01T00:01:00+00:00",
        )
        self.assertTrue(exists)
        self.assertEqual(claimed, intent.intent_id)
        second, exists = self.store.claim_recon_intent(
            self.mission.mission_id,
            action.fingerprint,
            worker_id="worker_b",
            now="2026-01-01T00:00:30+00:00",
            lease_expires_at="2026-01-01T00:02:00+00:00",
        )
        self.assertTrue(exists)
        self.assertIsNone(second)
        self.assertEqual(
            self.store.requeue_expired_recon_intents(
                self.mission.mission_id,
                now="2026-01-01T00:01:01+00:00",
            ),
            1,
        )
        pending = self.store.list_recon_intents(
            self.mission.mission_id, status=ReconIntentStatus.PENDING
        )
        self.assertEqual([item["intent_id"] for item in pending], [intent.intent_id])
        self.assertEqual(
            self.store.list_coverage(self.mission.mission_id)[0]["state"],
            "pending",
        )
        reclaimed, exists = self.store.claim_recon_intent(
            self.mission.mission_id,
            action.fingerprint,
            worker_id="worker_b",
            now="2026-01-01T00:01:01+00:00",
            lease_expires_at="2026-01-01T00:02:00+00:00",
        )
        self.assertTrue(exists)
        self.assertEqual(reclaimed, intent.intent_id)
        with self.assertRaisesRegex(RuntimeError, "owned by another worker"):
            self.store.finish_recon_intent(
                reclaimed,
                worker_id="worker_a",
                status=ReconIntentStatus.BLOCKED,
                updated_at="2026-01-01T00:01:05+00:00",
                error="stale worker result",
            )
        job = ToolJob(
            job_id="job_lease",
            mission_id=self.mission.mission_id,
            capability=action.capability,
            tool_name="fixture",
            action_fingerprint=action.fingerprint,
            target=action.target,
            command=("fixture",),
            status=JobStatus.SUCCEEDED,
            started_at=utc_now(),
        )
        self.store.record_job(job)
        self.store.record_artifact(
            Artifact(
                evidence_id="evidence_test",
                mission_id=self.mission.mission_id,
                job_id=job.job_id,
                directory="/tmp/evidence_test",
                stdout_sha256="a",
                stderr_sha256="b",
                manifest_sha256="c",
            )
        )
        self.store.finish_recon_intent(
            reclaimed,
            worker_id="worker_b",
            status=ReconIntentStatus.COMPLETED,
            updated_at="2026-01-01T00:01:10+00:00",
            evidence_id="evidence_test",
        )
        coverage = self.store.list_coverage(self.mission.mission_id)
        self.assertEqual(coverage[0]["state"], "complete")
        self.assertEqual(coverage[0]["evidence_ids"], ["evidence_test"])


if __name__ == "__main__":
    unittest.main()
