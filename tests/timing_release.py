"""Check release timing status and end-snapshot error handling deterministically."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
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
            "--expect-backend", "wide-asm-native",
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
        transferred = bytearray()

        def write_diagnostic(fd, message):
            if fd != 2:
                raise AssertionError(f"Expected standard error descriptor, got {fd}")
            diagnostics.append(message)
            if len(diagnostics) > len(diagnostics[0]) + 1:
                raise AssertionError("Diagnostic writer did not make progress")
            if stderr_failure == "broken_pipe":
                raise BrokenPipeError("injected stderr pipe failure")
            if stderr_failure == "closed":
                raise OSError("injected closed stderr")
            if stderr_failure == "zero":
                return 0
            if stderr_failure == "error_after_progress" and len(diagnostics) > 1:
                raise OSError("injected stderr failure after progress")
            count = min(7, len(message)) if stderr_failure in ("partial", "error_after_progress") else len(message)
            transferred.extend(message[:count])
            return count

        writer = nullcontext() if real_stderr else patch.object(os, "write", write_diagnostic)
        with patch.object(sys, "argv", arguments), patch.object(Path, "open", open_file), \
             patch.object(timing, "host_snapshot", snapshot), \
             patch.object(subprocess, "run", run), \
             patch.object(subprocess, "check_output", side_effect=["wide-asm-native\n", "[0]\n"]), \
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
            expected = (
                f"Warning: timing evidence is incomplete; failed to record end host conditions: "
                f"injected {failure} failure\n"
            ).encode("utf-8")
            if stderr_failure == "partial":
                expected_attempts = [expected[i:] for i in range(0, len(expected), 7)]
                expected_transferred = expected
            elif stderr_failure == "error_after_progress":
                expected_attempts = [expected, expected[7:]]
                expected_transferred = expected[:7]
            else:
                expected_attempts = [expected]
                expected_transferred = expected if stderr_failure is None else b""
            if diagnostics != expected_attempts:
                raise AssertionError(f"Unexpected diagnostic writes for {stderr_failure}")
            if transferred != expected_transferred:
                raise AssertionError(f"Unexpected diagnostic bytes transferred for {stderr_failure}")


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


def check_backend_mismatch():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        collector = root / "timing_samples"
        output = root / "evidence"
        arguments = [str(source), str(collector), str(output), "--cpu", "3", "--build", str(root),
                     "--expect-backend", "wide-asm-fallback"]
        errors = io.StringIO()
        with patch.object(sys, "argv", arguments), redirect_stderr(errors), \
             patch.object(subprocess, "check_output", return_value="wide\n") as probe:
            try:
                timing.main()
            except SystemExit as error:
                if error.code != 2 or "collector reported wide" not in errors.getvalue():
                    raise AssertionError("Missing backend mismatch diagnostic") from error
            else:
                raise AssertionError("C-only build accepted for assembly fallback")
            probe.assert_called_once_with(["taskset", "-c", "3", str(collector.resolve()), "--backend"], text=True)
            if output.exists():
                raise AssertionError("Created evidence for the wrong backend")


def check_build_source():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        checkout = root / "source checkout"
        git = ["git", "-C", str(checkout)]
        subprocess.run(["git", "init", "-q", str(checkout)], check=True)
        subprocess.run([*git, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "-c", "commit.gpgSign=false", "commit", "-qm", "source", "--allow-empty"], check=True)
        expected = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
        archive = checkout / "unpacked-archive"
        archive.mkdir()
        (archive / "source.txt").write_text("archive source\n")
        report = root / "source.log"
        for build_source in (checkout, archive):
            with report.open("w") as output:
                timing.record_build_source(output, f"CMAKE_HOME_DIRECTORY:INTERNAL={build_source}\n")
            evidence = report.read_text()
            if build_source == checkout and (expected not in evidence or "?? unpacked-archive/" not in evidence):
                raise AssertionError("The configured source checkout revision and status were not recorded")
            if build_source == archive and ("Source Git commit: unavailable" not in evidence or expected in evidence):
                raise AssertionError("The archive inherited the parent checkout's revision")


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--broken-stderr-child":
        status = check_status(int(sys.argv[2]), sys.argv[3], None, real_stderr=True)
        print(f"Screening returned {status}", flush=True)
        return status
    check_build_source()
    check_backend_mismatch()
    for status in (0, 1, 2, None):
        for failure in (None, "open", "write"):
            for stderr_failure in (None, "broken_pipe", "closed", "partial", "zero", "error_after_progress"):
                check_status(status, failure, stderr_failure)
    for status in (0, 1, 2):
        for failure in ("open", "write"):
            check_process_exit(status, failure)
    return 0


if __name__ == "__main__":
    sys.exit(main())
