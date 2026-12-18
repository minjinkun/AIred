from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from offensive_agent.cli import main


class CliTest(unittest.TestCase):
    def test_init_then_status_from_reopened_database(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = str(Path(temporary) / "state.db")
            artifacts = str(Path(temporary) / "artifacts")
            init_output = StringIO()
            with redirect_stdout(init_output):
                result = main(
                    [
                        "--db",
                        database,
                        "--artifacts",
                        artifacts,
                        "init",
                        "--objective",
                        "정보 탈취",
                        "--seed",
                        "10.20.0.0/24",
                        "--scope",
                        "10.20.0.0/24",
                    ]
                )
            self.assertEqual(result, 0)
            mission_id = json.loads(init_output.getvalue())["mission_id"]

            status_output = StringIO()
            with redirect_stdout(status_output):
                result = main(
                    [
                        "--db",
                        database,
                        "--artifacts",
                        artifacts,
                        "status",
                        "--mission",
                        mission_id,
                    ]
                )
            self.assertEqual(result, 0)
            status = json.loads(status_output.getvalue())
            self.assertEqual(status["objective"], "information_theft")
            self.assertEqual(status["status"], "ready")

    def test_init_rejects_seed_outside_arena_scope(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            error_output = StringIO()
            with redirect_stderr(error_output):
                result = main(
                    [
                        "--db",
                        str(Path(temporary) / "state.db"),
                        "--artifacts",
                        str(Path(temporary) / "artifacts"),
                        "init",
                        "--objective",
                        "정보 탈취",
                        "--seed",
                        "10.21.0.0/24",
                        "--scope",
                        "10.20.0.0/24",
                    ]
                )
            self.assertEqual(result, 2)
            self.assertIn("outside allowed scope", error_output.getvalue())


if __name__ == "__main__":
    unittest.main()
