"""Run calibrated timing screens on a quiet, pinned Linux CPU."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("collector", type=Path)
    parser.add_argument("output", type=Path, help="new directory for traces and evidence")
    parser.add_argument("--cpu", type=int, required=True)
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
    driver = Path(__file__).with_name("check-timing.py").resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    configuration = (args.build / "CMakeCache.txt").read_text()
    # CMakeCache includes compiler and flag settings. Keep the full file
    # with the local evidence and identify the actual measured executable.
    (args.output / "CMakeCache.txt").write_text(configuration)
    with (args.output / "environment.txt").open("w") as file:
        for command in (["git", "rev-parse", "HEAD"], ["git", "status", "--porcelain"],
                        ["lscpu"],
                        ["taskset", "-c", str(args.cpu), "true"]):
            subprocess.run(command, check=True, stdout=file, stderr=file)
        file.write(f"collector sha256: {hashlib.sha256(collector.read_bytes()).hexdigest()}\n")
        for library in sorted(args.build.glob("libsecp521r1.*")):
            if library.is_file():
                file.write(f"{library.name} sha256: {hashlib.sha256(library.read_bytes()).hexdigest()}\n")
        file.write(f"CPU: {args.cpu}\nSamples: {args.samples}\nSeeds: {seeds}\n")
    status = 0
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
    return status


if __name__ == "__main__":
    sys.exit(main())
