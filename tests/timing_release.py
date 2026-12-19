"""Check release timing status and end-snapshot error handling deterministically."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch


source = Path(__file__).resolve().parents[1] / "tools" / "release-timing.py"
spec = importlib.util.spec_from_file_location("release_timing", source)
timing = importlib.util.module_from_spec(spec)
with patch.object(sys, "dont_write_bytecode", True):
    spec.loader.exec_module(timing)


class DiagnosticStream(io.StringIO):
    def __init__(self, failure):
        super().__init__()
        self.failure = failure
        self.failed = False

    def write(self, text):
        if self.failure == "write":
            self.failed = True
            raise BrokenPipeError("injected stderr write failure")
        if self.failure == "closed":
            self.failed = True
            raise ValueError("injected closed stderr")
        return super().write(text)

    def flush(self):
        if self.failure == "flush":
            self.failed = True
            raise OSError("injected stderr flush failure")
        return super().flush()


def check_status(status, failure, stderr_failure):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        collector = root / "collector"
        collector.write_bytes(b"test collector")
        (root / "CMakeCache.txt").write_text("Test build configuration")
        output = root / "evidence"
        arguments = [
            str(source), str(collector), str(output), "--cpu", "0",
            "--build", str(root), "--samples", "64", "--seed", "521", "--seed", "602",
        ]
        original_open = Path.open

        def open_file(path, mode="r", *args, **kwargs):
            if failure == "open" and path == output / "environment.txt" and mode == "a":
                raise OSError("injected open failure")
            return original_open(path, mode, *args, **kwargs)

        def snapshot(file, cpu, phase):
            if failure == "write" and phase == "End":
                raise OSError("injected write failure")
            file.write(f"{phase} CPU {cpu}\n")

        def run(command, **kwargs):
            if command[0] != "taskset":
                return subprocess.CompletedProcess(command, 0)
            if status is None:
                raise OSError("injected screening failure")
            return subprocess.CompletedProcess(command, status)

        stderr = DiagnosticStream(stderr_failure)
        with patch.object(sys, "argv", arguments), patch.object(Path, "open", open_file), \
             patch.object(timing, "host_snapshot", snapshot), \
             patch.object(subprocess, "run", run), \
             patch.object(subprocess, "check_output", return_value="[0]\n"), \
             redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            if status is None:
                try:
                    timing.main()
                except OSError as error:
                    if str(error) != "injected screening failure":
                        raise AssertionError(f"Screening error was replaced: {error}") from error
                else:
                    raise AssertionError("Screening error was suppressed")
            else:
                result = timing.main()
                if result != status:
                    raise AssertionError(f"Expected status {status}, got {result}")
        if failure is None:
            if "End CPU 0" not in (output / "environment.txt").read_text():
                raise AssertionError("End snapshot missing")
            if stderr.getvalue() or stderr.failed:
                raise AssertionError("Unexpected end snapshot warning")
        elif stderr_failure is not None:
            if not stderr.failed:
                raise AssertionError(f"Expected injected stderr {stderr_failure} failure")
        else:
            if "timing evidence is incomplete" not in stderr.getvalue():
                raise AssertionError("Missing incomplete evidence warning")
            if f"injected {failure} failure" not in stderr.getvalue():
                raise AssertionError("Missing snapshot failure detail")


for status in (0, 1, 2, None):
    for failure in (None, "open", "write"):
        for stderr_failure in (None, "write", "flush", "closed"):
            check_status(status, failure, stderr_failure)
