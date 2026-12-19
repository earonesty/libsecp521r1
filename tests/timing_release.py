"""Check release timing status and end-snapshot error handling deterministically."""

from contextlib import nullcontext, redirect_stdout
import importlib.util
import io
import os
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


def check_status(status, failure, stderr_failure, real_stderr=False):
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

        diagnostics = []

        def write_diagnostic(fd, message):
            if fd != 2:
                raise AssertionError(f"Expected standard error descriptor, got {fd}")
            diagnostics.append(message)
            if stderr_failure == "broken_pipe":
                raise BrokenPipeError("injected stderr pipe failure")
            if stderr_failure == "closed":
                raise OSError("injected closed stderr")
            return len(message)

        writer = nullcontext() if real_stderr else patch.object(os, "write", write_diagnostic)
        with patch.object(sys, "argv", arguments), patch.object(Path, "open", open_file), \
             patch.object(timing, "host_snapshot", snapshot), \
             patch.object(subprocess, "run", run), \
             patch.object(subprocess, "check_output", return_value="[0]\n"), \
             redirect_stdout(io.StringIO()), writer:
            if real_stderr:
                # Leave stderr untouched through interpreter shutdown.
                return timing.main()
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
            if diagnostics:
                raise AssertionError("Unexpected end snapshot warning")
        else:
            if len(diagnostics) != 1:
                raise AssertionError("Expected one best-effort diagnostic write")
            warning = diagnostics[0].decode("utf-8")
            if "timing evidence is incomplete" not in warning:
                raise AssertionError("Missing incomplete evidence warning")
            if f"injected {failure} failure" not in warning:
                raise AssertionError("Missing snapshot failure detail")


def check_process_exit(status, failure):
    reader, writer = os.pipe()
    # A pipe with no reader fails writes immediately and deterministically.
    os.close(reader)
    try:
        command = [sys.executable, *(["-O"] * sys.flags.optimize), str(Path(__file__).resolve()),
                   "--broken-stderr-child", str(status), failure]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=writer, text=True)
    finally:
        os.close(writer)
    if result.stdout != f"Screening returned {status}\n":
        raise AssertionError("Screening failed to return the expected result before shutdown")
    if result.returncode != status:
        raise AssertionError(f"Broken stderr changed process exit {status} to {result.returncode}")


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--broken-stderr-child":
        status = check_status(int(sys.argv[2]), sys.argv[3], None, real_stderr=True)
        print(f"Screening returned {status}", flush=True)
        return status
    for status in (0, 1, 2, None):
        for failure in (None, "open", "write"):
            for stderr_failure in (None, "broken_pipe", "closed"):
                check_status(status, failure, stderr_failure)
    for status in (0, 1, 2):
        for failure in ("open", "write"):
            check_process_exit(status, failure)
    return 0


if __name__ == "__main__":
    sys.exit(main())
