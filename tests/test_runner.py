import subprocess
import sys
import unittest

from offensive_agent.runner import OutputLimitExceeded, SubprocessRunner


class SubprocessRunnerTest(unittest.TestCase):
    def test_enforces_combined_output_limit_and_preserves_bounded_output(self) -> None:
        runner = SubprocessRunner()
        with self.assertRaises(OutputLimitExceeded) as raised:
            runner.run(
                (sys.executable, "-c", "print('x' * 10000)"),
                timeout_seconds=2,
                max_output_bytes=128,
            )
        self.assertLessEqual(
            len(raised.exception.stdout) + len(raised.exception.stderr), 128
        )
        self.assertTrue(raised.exception.stdout.startswith(b"x"))

    def test_terminates_process_on_timeout(self) -> None:
        runner = SubprocessRunner()
        with self.assertRaises(subprocess.TimeoutExpired):
            runner.run(
                (sys.executable, "-c", "import time; time.sleep(5)"),
                timeout_seconds=0.05,
                max_output_bytes=1024,
            )


if __name__ == "__main__":
    unittest.main()
