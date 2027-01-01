"""Run calibrated timing screens on a quiet, pinned Linux CPU."""

import argparse
from datetime import datetime, timezone
import hashlib
import os
import platform
from pathlib import Path
import subprocess
import sys


def read_setting(path):
    try:
        return path.read_text(encoding="ascii").strip()
    except OSError:
        return "unavailable"


def host_snapshot(file, cpu, phase):
    """Record available host state without changing affinity or power settings."""
    root = Path(f"/sys/devices/system/cpu/cpu{cpu}")
    file.write(f"\n{phase} UTC: {datetime.now(timezone.utc).isoformat()}\n")
    file.write(f"{phase} load averages (1, 5, 15 min): {os.getloadavg()}\n")
    file.write(f"Kernel: {platform.release()} ({platform.version()})\n")
    file.write(f"Runner affinity CPUs: {sorted(os.sched_getaffinity(0))}\n")
    for setting in ("microcode/version", "topology/core_id", "topology/physical_package_id",
                    "topology/thread_siblings_list", "topology/core_cpus_list",
                    "cpufreq/scaling_driver", "cpufreq/scaling_governor",
                    "cpufreq/scaling_min_freq", "cpufreq/scaling_max_freq",
                    "cpufreq/scaling_cur_freq", "cpufreq/energy_performance_preference",
                    "cpufreq/boost", "cpufreq/base_frequency"):
        file.write(f"CPU {cpu} {setting}: {read_setting(root / setting)}\n")
    file.flush()


def record_build_source(file, configuration):
    prefix = "CMAKE_HOME_DIRECTORY:INTERNAL="
    source = next((line[len(prefix):] for line in configuration.splitlines()
                   if line.startswith(prefix)), "")
    if not source:
        file.write("CMake source directory: unavailable\n")
        return

    source_path = Path(source).resolve()
    file.write(f"CMake source directory: {source_path}\n")
    git = ["git", "-C", str(source_path)]
    root = subprocess.run([*git, "rev-parse", "--show-toplevel"], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, check=False)
    if root.returncode != 0 or Path(root.stdout.rstrip("\n")).resolve() != source_path:
        file.write("Source Git commit: unavailable (CMake source directory is not a checkout root)\n")
        return

    file.write("Source Git commit and worktree status:\n")
    file.flush()
    subprocess.run([*git, "rev-parse", "HEAD"], check=True, stdout=file, stderr=file)
    subprocess.run([*git, "status", "--porcelain"], check=True, stdout=file, stderr=file)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("collector", type=Path)
    parser.add_argument("output", type=Path, help="new directory for traces and evidence")
    parser.add_argument("--cpu", type=int, required=True)
    parser.add_argument("--expect-backend", choices=("portable", "wide", "wide-asm-native", "wide-asm-fallback"),
                        help="check the collector's backend on the selected CPU before screening")
    parser.add_argument("--samples", type=int, default=20000)
    parser.add_argument("--seed", type=int, action="append", help="repeat to specify independent seeds")
    parser.add_argument("--build", type=Path, required=True, help="CMake build directory for the collector")
    args = parser.parse_args()
    seeds = args.seed or [521, 602, 713]
    if len(set(seeds)) != len(seeds):
        parser.error("seeds must be distinct")
    if len(seeds) < 2 or args.samples < 64 or any(not 0 < seed < 2**32 for seed in seeds):
        parser.error("use at least two distinct nonzero 32-bit seeds and 64 or more samples")
    collector = args.collector.resolve()
    if args.expect_backend:
        backend = subprocess.check_output(["taskset", "-c", str(args.cpu), str(collector), "--backend"],
                                          text=True).strip()
        if backend != args.expect_backend:
            parser.error(f"expected {args.expect_backend} on CPU {args.cpu}, collector reported {backend}")
    driver = Path(__file__).with_name("check-timing.py").resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    configuration = (args.build / "CMakeCache.txt").read_text()
    # CMakeCache includes compiler and flag settings. Keep the full file
    # with the local evidence and identify the actual measured executable.
    (args.output / "CMakeCache.txt").write_text(configuration)
    environment = args.output / "environment.txt"
    with environment.open("w") as file:
        host_snapshot(file, args.cpu, "Start")
        record_build_source(file, configuration)
        file.flush()
        subprocess.run(["lscpu"], check=True, stdout=file, stderr=file)
        file.write(f"collector sha256: {hashlib.sha256(collector.read_bytes()).hexdigest()}\n")
        for library in sorted(args.build.glob("libsecp521r1.*")):
            if library.is_file():
                file.write(f"{library.name} sha256: {hashlib.sha256(library.read_bytes()).hexdigest()}\n")
        file.write(f"CPU: {args.cpu}\nSamples: {args.samples}\nSeeds: {seeds}\n")
        affinity = subprocess.check_output([
            "taskset", "-c", str(args.cpu), sys.executable, "-c",
            "import os; print(sorted(os.sched_getaffinity(0)))",
        ], text=True)
        file.write(f"Inherited collector affinity CPUs: {affinity}")
    status = 0
    try:
        for seed in seeds:
            for operation in ("keygen", "sign", "sign-nonce", "ecdh", "ecdh-derive", "keypair-tweak"):
                for mode in ("unblinded", "blinded"):
                    name = f"{operation}-{mode}-{seed}"
                    command = [
                        "taskset", "-c", str(args.cpu), sys.executable, str(driver),
                        "run", str(collector), operation, "--samples", str(args.samples),
                        "--seed", str(seed), "--output", str(args.output / f"{name}.csv"),
                    ]
                    if mode == "blinded":
                        command.append("--blinded")
                    print(f"Screening {name}", flush=True)
                    with (args.output / f"{name}.log").open("w") as log:
                        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
                    status = max(status, result.returncode if result.returncode in (0, 1) else 2)
                    print(f"{name}: status {result.returncode}", flush=True)
    finally:
        try:
            with environment.open("a") as file:
                host_snapshot(file, args.cpu, "End")
        except OSError as error:
            warning = f"Warning: timing evidence is incomplete; failed to record end host conditions: {error}\n"
            try:
                # Write directly to standard error so interpreter shutdown
                # cannot retry a failed buffered diagnostic and replace the status.
                remaining = warning.encode("utf-8", errors="backslashreplace")
                while remaining:
                    written = os.write(2, remaining)
                    if written <= 0:
                        break
                    remaining = remaining[written:]
            except OSError:
                pass
    return status


if __name__ == "__main__":
    sys.exit(main())
