from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
from typing import Sequence


class OutputLimitExceeded(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        stdout: bytes,
        stderr: bytes,
        return_code: int,
    ) -> None:
        super().__init__(message)
        self.stdout = stdout
        self.stderr = stderr
        self.return_code = return_code


class SubprocessRunner:
    def run(
        self,
        command: Sequence[str],
        *,
        timeout_seconds: int,
        max_output_bytes: int,
    ) -> subprocess.CompletedProcess[bytes]:
        started = time.monotonic()
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            process = subprocess.Popen(
                list(command),
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
            )
            while process.poll() is None:
                output_size = self._size(stdout_file) + self._size(stderr_file)
                if output_size > max_output_bytes:
                    self._terminate(process)
                    stdout, stderr = self._read_bounded(
                        stdout_file, stderr_file, max_output_bytes
                    )
                    raise OutputLimitExceeded(
                        f"tool output exceeded limit: {output_size} > {max_output_bytes} bytes",
                        stdout=stdout,
                        stderr=stderr,
                        return_code=process.returncode if process.returncode is not None else -1,
                    )
                if time.monotonic() - started > timeout_seconds:
                    self._terminate(process)
                    stdout, stderr = self._read_bounded(
                        stdout_file, stderr_file, max_output_bytes
                    )
                    raise subprocess.TimeoutExpired(
                        list(command), timeout_seconds, output=stdout, stderr=stderr
                    )
                time.sleep(0.02)

            output_size = self._size(stdout_file) + self._size(stderr_file)
            stdout, stderr = self._read_bounded(stdout_file, stderr_file, max_output_bytes)
            if output_size > max_output_bytes:
                raise OutputLimitExceeded(
                    f"tool output exceeded limit: {output_size} > {max_output_bytes} bytes",
                    stdout=stdout,
                    stderr=stderr,
                    return_code=process.returncode,
                )
            return subprocess.CompletedProcess(
                args=list(command),
                returncode=process.returncode,
                stdout=stdout,
                stderr=stderr,
            )

    @staticmethod
    def _size(file: object) -> int:
        fileno = getattr(file, "fileno")
        return os.fstat(fileno()).st_size

    @staticmethod
    def _read_bounded(
        stdout_file: object, stderr_file: object, limit: int
    ) -> tuple[bytes, bytes]:
        seek_stdout = getattr(stdout_file, "seek")
        read_stdout = getattr(stdout_file, "read")
        seek_stderr = getattr(stderr_file, "seek")
        read_stderr = getattr(stderr_file, "read")
        seek_stdout(0)
        stdout = read_stdout(limit)
        remaining = max(0, limit - len(stdout))
        seek_stderr(0)
        stderr = read_stderr(remaining)
        return stdout, stderr

    @staticmethod
    def _terminate(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=0.5)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
