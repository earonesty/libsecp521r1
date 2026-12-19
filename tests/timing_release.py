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


def check_status(status, failure):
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

        stderr = io.StringIO()
        with patch.object(sys, "argv", arguments), patch.object(Path, "open", open_file), \
             patch.object(timing, "host_snapshot", snapshot), \
             patch.object(subprocess, "run", run), \
             patch.object(subprocess, "check_output", return_value="[0]\n"), \
             redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            if status is None:
                try:
                    timing.main()
                except OSError as error:
                    assert str(error) == "injected screening failure"
                else:
                    raise AssertionError("Screening error was suppressed")
            else:
                assert timing.main() == status
        if failure is None:
            assert "End CPU 0" in (output / "environment.txt").read_text()
            assert stderr.getvalue() == ""
        else:
            assert "timing evidence is incomplete" in stderr.getvalue()
            assert f"injected {failure} failure" in stderr.getvalue()


for status in (0, 1, 2, None):
    for failure in (None, "open", "write"):
        check_status(status, failure)
