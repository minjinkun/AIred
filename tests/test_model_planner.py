import json
from pathlib import Path
import sys
import tempfile
import unittest

from offensive_agent.adapters.base import ToolAdapter
from offensive_agent.model_planner import ModelPlanner
from offensive_agent.models import (
    Action,
    Artifact,
    JobStatus,
    Mission,
    Objective,
    ObservationEvent,
    ReconIntent,
    ToolJob,
    utc_now,
)
from offensive_agent.registry import ToolRegistry
from offensive_agent.storage import SQLiteStore


class FakeAdapter(ToolAdapter):
    binary = sys.executable

    def __init__(self, capability: str, description: str) -> None:
        self.capability = capability
        self.tool_name = capability
        self.description = description

    def build_command(self, action: Action) -> tuple[str, ...]:
        rate = action.parameters.get("rate")
        if rate is not None and (not isinstance(rate, int) or rate < 1):
            raise ValueError("rate must be a positive integer")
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


class FakeClient:
    def __init__(self, responses: list[dict[str, object]]) -> None:
        self.responses = [json.dumps(item) for item in responses]
        self.calls: list[list[dict[str, str]]] = []

    def complete(self, messages: list[dict[str, str]]) -> str:
        self.calls.append(messages)
        return self.responses.pop(0)


class ModelPlannerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.temp.name) / "state.db")
        self.mission = Mission.create(Objective.INFORMATION_THEFT)
        self.store.create_mission(self.mission)
        self.registry = ToolRegistry(
            [
                FakeAdapter("observe_local_network", "Observe local IPv4 routes."),
                FakeAdapter("observe_neighbors", "Observe local IPv4 neighbors."),
                FakeAdapter("discover_network", "Discover hosts and services."),
                FakeAdapter("browse_http", "Browse an observed HTTP endpoint."),
            ]
        )

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    def _record_network(self, action: Action | None = None) -> None:
        action = action or Action("observe_local_network", "local")
        job = ToolJob(
            job_id="job_route",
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
                evidence_id="evidence_route",
                mission_id=self.mission.mission_id,
                job_id=job.job_id,
                directory="/tmp/evidence_route",
                stdout_sha256="a",
                stderr_sha256="b",
                manifest_sha256="c",
            )
        )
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

    def test_context_contains_objective_but_no_arena_policy(self) -> None:
        client = FakeClient(
            [
                {
                    "decision": "act",
                    "capability": "observe_local_network",
                    "target": "local",
                    "parameters": {},
                    "rationale": "Establish what is locally observable.",
                }
            ]
        )
        planner = ModelPlanner(client=client, registry=self.registry)
        action = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(action.target, "local")
        serialized = json.dumps(client.calls[0])
        self.assertIn("information_theft", serialized)
        self.assertNotIn("allowed_targets", serialized)
        self.assertNotIn("198.51.100.0/24", serialized)

    def test_local_target_is_allowed_for_neighbor_observation(self) -> None:
        client = FakeClient(
            [
                {
                    "decision": "act",
                    "capability": "observe_neighbors",
                    "target": "local",
                    "parameters": {},
                    "rationale": "Observe the local neighbor cache.",
                }
            ]
        )
        planner = ModelPlanner(client=client, registry=self.registry)
        action = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(action.capability, "observe_neighbors")

    def test_retries_an_invented_target_then_accepts_grounded_action(self) -> None:
        self._record_network()
        client = FakeClient(
            [
                {
                    "decision": "act",
                    "capability": "discover_network",
                    "target": "198.51.100.10",
                    "parameters": {},
                    "rationale": "Invented target.",
                },
                {
                    "decision": "act",
                    "capability": "discover_network",
                    "target": "192.0.2.0/24",
                    "parameters": {"timing": "T3"},
                    "rationale": "Scan the observed route.",
                },
            ]
        )
        planner = ModelPlanner(client=client, registry=self.registry)
        action = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(action.target, "192.0.2.0/24")
        self.assertEqual(len(client.calls), 2)

    def test_repeated_action_is_rejected_and_model_can_finish(self) -> None:
        self._record_network()
        repeated = {
            "decision": "act",
            "capability": "observe_local_network",
            "target": "local",
            "parameters": {},
            "rationale": "Repeat.",
        }
        client = FakeClient([repeated, {"decision": "finish", "rationale": "Done."}])
        planner = ModelPlanner(client=client, registry=self.registry)
        self.assertIsNone(planner.next_action(self.store, self.mission.mission_id))
        self.assertEqual(len(client.calls), 2)

    def test_invalid_parameters_are_replanned_before_execution(self) -> None:
        self._record_network()
        client = FakeClient(
            [
                {
                    "decision": "act",
                    "capability": "discover_network",
                    "target": "192.0.2.0/24",
                    "parameters": {"rate": 0},
                    "rationale": "Invalid rate.",
                },
                {
                    "decision": "act",
                    "capability": "discover_network",
                    "target": "192.0.2.0/24",
                    "parameters": {"rate": 10},
                    "rationale": "Valid rate.",
                },
            ]
        )
        planner = ModelPlanner(client=client, registry=self.registry)
        action = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(action.parameters["rate"], 10)
        self.assertEqual(len(client.calls), 2)

    def test_pending_recon_intent_must_be_selected_without_parameter_drift(self) -> None:
        self._record_network()
        expected = Action(
            "discover_network",
            "192.0.2.0/24",
            {"timing": "T3", "top_ports": 1000},
        )
        self.store.enqueue_recon_intents(
            [
                ReconIntent.create(
                    mission_id=self.mission.mission_id,
                    asset_key="network:192.0.2.0/24",
                    facet="host_and_service_discovery",
                    action=expected,
                    expected_asset_types=("host", "service"),
                    priority=90,
                )
            ]
        )
        client = FakeClient(
            [
                {
                    "decision": "act",
                    "capability": "discover_network",
                    "target": "192.0.2.0/24",
                    "parameters": {"timing": "T4", "top_ports": 1000},
                    "rationale": "Alter the queued parameters.",
                },
                {
                    "decision": "act",
                    "capability": "discover_network",
                    "target": "192.0.2.0/24",
                    "parameters": {"timing": "T3", "top_ports": 1000},
                    "rationale": "Execute the grounded recon intent.",
                },
            ]
        )
        planner = ModelPlanner(client=client, registry=self.registry)
        selected = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(selected.parameters, expected.parameters)
        self.assertEqual(len(client.calls), 2)
        serialized = json.dumps(client.calls[0])
        self.assertIn("host_and_service_discovery", serialized)
        self.assertNotIn("allowed_targets", serialized)

    def test_submit_form_rejects_unobserved_field_then_replans(self) -> None:
        action = Action("browse_http", "http://192.0.2.15/login")
        job = ToolJob(
            job_id="job_browser",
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
                evidence_id="evidence_browser",
                mission_id=self.mission.mission_id,
                job_id=job.job_id,
                directory="/tmp/evidence_browser",
                stdout_sha256="a",
                stderr_sha256="b",
                manifest_sha256="c",
            )
        )
        self.store.record_events(
            [
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="playwright",
                    asset_type="endpoint",
                    asset_key="endpoint:http://192.0.2.15/login",
                    facts={"url": "http://192.0.2.15/login"},
                    evidence_id="evidence_browser",
                ),
                ObservationEvent(
                    mission_id=self.mission.mission_id,
                    source_tool="playwright",
                    asset_type="form",
                    asset_key="form:login",
                    facts={
                        "source_url": "http://192.0.2.15/login",
                        "url": "http://192.0.2.15/session",
                        "index": 0,
                        "session": "anonymous",
                        "fields": [
                            {"name": "username", "type": "text"},
                            {"name": "password", "type": "password"},
                        ],
                    },
                    evidence_id="evidence_browser",
                ),
            ]
        )
        base = {
            "decision": "act",
            "capability": "browse_http",
            "target": "http://192.0.2.15/login",
            "rationale": "Submit the observed login form.",
        }
        client = FakeClient(
            [
                {
                    **base,
                    "parameters": {
                        "operation": "submit_form",
                        "form_index": 0,
                        "fields": {"invented": "value"},
                    },
                },
                {
                    **base,
                    "parameters": {
                        "operation": "submit_form",
                        "form_index": 0,
                        "fields": {"username": "alice", "password": "secret"},
                    },
                },
            ]
        )
        planner = ModelPlanner(client=client, registry=self.registry)
        selected = planner.next_action(self.store, self.mission.mission_id)
        self.assertEqual(selected.parameters["fields"]["username"], "alice")
        self.assertEqual(len(client.calls), 2)


if __name__ == "__main__":
    unittest.main()
