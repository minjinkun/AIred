from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from offensive_agent.cli import _run_steps, main


class CliTest(unittest.TestCase):
    def test_run_steps_preserves_partial_result_on_control_error(self) -> None:
        class FailingEngine:
            def step(self, mission_id: str) -> object:
                del mission_id
                raise RuntimeError("model endpoint unavailable")

        steps, termination, error = _run_steps(FailingEngine(), "mission_test", 3)
        self.assertEqual(steps, [])
        self.assertEqual(termination, "control_error")
        self.assertIn("model endpoint unavailable", error)

    def test_mission_and_arena_policy_use_separate_databases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_database = str(Path(temporary) / "state.db")
            arena_database = str(Path(temporary) / "arena.db")
            init_output = StringIO()
            with redirect_stdout(init_output):
                result = main(
                    [
                        "--db",
                        state_database,
                        "--arena-db",
                        arena_database,
                        "init",
                        "--objective",
                        "정보 탈취",
                    ]
                )
            self.assertEqual(result, 0)
            mission_id = json.loads(init_output.getvalue())["mission_id"]

            with redirect_stdout(StringIO()):
                result = main(
                    [
                        "--db",
                        state_database,
                        "--arena-db",
                        arena_database,
                        "arena-config",
                        "--mission",
                        mission_id,
                        "--scope",
                        "192.0.2.0/24",
                    ]
                )
            self.assertEqual(result, 0)

            with sqlite3.connect(state_database) as state_connection:
                tables = {
                    row[0]
                    for row in state_connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    )
                }
                self.assertNotIn("policies", tables)
                self.assertNotIn("192.0.2.0/24", "\n".join(state_connection.iterdump()))
            with sqlite3.connect(arena_database) as arena_connection:
                policy = arena_connection.execute(
                    "SELECT allowed_targets_json FROM policies WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
                self.assertIsNotNone(policy)
                self.assertIn("192.0.2.0/24", policy[0])

            status_output = StringIO()
            with redirect_stdout(status_output):
                result = main(
                    [
                        "--db",
                        state_database,
                        "--arena-db",
                        arena_database,
                        "status",
                        "--mission",
                        mission_id,
                    ]
                )
            self.assertEqual(result, 0)
            status = json.loads(status_output.getvalue())
            self.assertEqual(status["objective"], "information_theft")
            self.assertEqual(status["status"], "ready")

    def test_step_requires_separately_configured_arena_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_database = str(Path(temporary) / "state.db")
            arena_database = str(Path(temporary) / "arena.db")
            init_output = StringIO()
            with redirect_stdout(init_output):
                result = main(
                    [
                        "--db",
                        state_database,
                        "--arena-db",
                        arena_database,
                        "init",
                        "--objective",
                        "정보 탈취",
                    ]
                )
            self.assertEqual(result, 0)
            mission_id = json.loads(init_output.getvalue())["mission_id"]

            error_output = StringIO()
            with redirect_stderr(error_output):
                result = main(
                    [
                        "--db",
                        state_database,
                        "--arena-db",
                        arena_database,
                        "step",
                        "--mission",
                        mission_id,
                    ]
                )
            self.assertEqual(result, 2)
            self.assertIn("arena policy not found", error_output.getvalue())

    def test_goal_uses_trusted_profile_without_copying_scope_to_agent_db(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_database = str(Path(temporary) / "state.db")
            arena_database = str(Path(temporary) / "arena.db")
            with redirect_stdout(StringIO()):
                result = main(
                    [
                        "--db",
                        state_database,
                        "--arena-db",
                        arena_database,
                        "arena-profile",
                        "--name",
                        "lab",
                        "--scope",
                        "192.0.2.0/24",
                    ]
                )
            self.assertEqual(result, 0)

            output = StringIO()
            with patch(
                "offensive_agent.cli._run_steps",
                return_value=([], "max_steps", None),
            ), redirect_stdout(output):
                result = main(
                    [
                        "--planner",
                        "deterministic",
                        "--db",
                        state_database,
                        "--arena-db",
                        arena_database,
                        "/goal",
                        "정보_탈취",
                        "--profile",
                        "lab",
                    ]
                )
            self.assertEqual(result, 0)
            report = json.loads(output.getvalue())
            mission_id = report["experiment"]["mission_id"]
            self.assertEqual(report["experiment"]["objective"], "information_theft")
            self.assertFalse(report["outcome"]["goal_verified"])
            self.assertNotIn("192.0.2.0/24", output.getvalue())

            with sqlite3.connect(state_database) as connection:
                self.assertNotIn("192.0.2.0/24", "\n".join(connection.iterdump()))
            with sqlite3.connect(arena_database) as connection:
                policy = connection.execute(
                    "SELECT allowed_targets_json FROM policies WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
                self.assertIn("192.0.2.0/24", policy[0])


if __name__ == "__main__":
    unittest.main()
