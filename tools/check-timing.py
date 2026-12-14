"""Collect or reanalyze fixed-versus-random timing samples."""

import argparse
import csv
import io
import math
from pathlib import Path
import statistics
import subprocess


THRESHOLD = 5.0
QUANTILES = (100, 99, 95, 90)
OPERATIONS = ("keygen", "sign", "sign-nonce", "ecdh", "ecdh-derive", "keypair-tweak")
METADATA = ("operation", "context", "backend", "compiler", "config", "seed", "clock", "ticks_per_second")


def read_trace(text):
    rows = csv.reader(io.StringIO(text))
    metadata = {}
    for name in METADATA:
        row = next(rows, ())
        if len(row) != 2 or row[0] != name or not row[1]:
            raise ValueError(f"expected {name} in timing trace")
        metadata[name] = row[1]
    rate = int(metadata["ticks_per_second"])
    if rate <= 0 or next(rows, ()) != ["class", "ticks"]:
        raise ValueError("invalid timing trace header")
    groups = ([], [])
    for row in rows:
        if len(row) != 2 or row[0] not in ("0", "1"):
            raise ValueError("invalid timing sample")
        ticks = int(row[1])
        if ticks < 0:
            raise ValueError("negative timing sample")
        groups[int(row[0])].append(ticks)
    if min(map(len, groups)) < 2:
        raise ValueError("timing trace needs at least two samples per class")
    return metadata, rate, groups


def welch(a, b):
    if min(len(a), len(b)) < 2:
        return None
    difference = statistics.mean(a) - statistics.mean(b)
    variance = statistics.variance(a) / len(a) + statistics.variance(b) / len(b)
    if variance == 0:
        return math.copysign(math.inf, difference) if difference else None
    return difference / math.sqrt(variance)


def summarize(text):
    metadata, rate, groups = read_trace(text)
    pooled = sorted(groups[0] + groups[1])
    print(" ".join(f"{key}={metadata[key]}" for key in METADATA[:-1]), flush=True)
    print("Pooled limit   Fixed n  Random n  Fixed mean (us)  Random mean (us)    Welch t")
    scores = []
    for quantile in QUANTILES:
        # A single threshold for both classes preserves the comparison.
        cutoff = pooled[((len(pooled) - 1) * quantile + 99) // 100]
        fixed, random = ([x for x in group if x <= cutoff] for group in groups)
        t = welch(fixed, random)
        if t is not None:
            scores.append(abs(t))
        means = [f"{statistics.mean(g) * 1e6 / rate:.3f}" if g else "-" for g in (fixed, random)]
        score = "-" if t is None else f"{t:+.2f}"
        print(f"{quantile:>11}% {len(fixed):9d} {len(random):9d} {means[0]:>16} {means[1]:>17} {score:>10}")
    if not scores:
        raise ValueError("timing samples have insufficient variance")
    peak = max(scores)
    print(f"Peak |t| {peak:.2f}", flush=True)
    return peak


def collect(binary, operation, context, samples, seed):
    completed = subprocess.run(
        [str(binary.resolve()), operation, context, str(samples), str(seed)],
        check=True, stdout=subprocess.PIPE, text=True,
    )
    metadata, _, groups = read_trace(completed.stdout)
    if metadata["operation"] != operation or metadata["context"] != context or int(metadata["seed"]) != seed:
        raise ValueError("collector metadata differs from the requested run")
    if tuple(map(len, groups)) != ((samples + 1) // 2, samples // 2):
        raise ValueError("collector returned an incomplete or unbalanced trace")
    return completed.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="calibrate, collect and analyze on this host")
    run.add_argument("collector", type=Path)
    run.add_argument("operation", choices=OPERATIONS)
    run.add_argument("--blinded", action="store_true")
    run.add_argument("--samples", type=int, default=20000)
    run.add_argument("--seed", type=int, default=521)
    run.add_argument("--output", type=Path, help="save the operation trace")
    analyze = commands.add_parser("analyze", help="analyze a raw trace again")
    analyze.add_argument("trace", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "run":
            if args.samples < 64 or not 0 < args.seed <= (1 << 32) - 1:
                raise ValueError("at least 64 samples and a nonzero 32-bit seed are required")
            calibration = collect(args.collector, "calibration", "unblinded", 2048, args.seed)
            if summarize(calibration) < THRESHOLD:
                raise ValueError("timer failed to distinguish the positive calibration control")
            trace = collect(args.collector, args.operation, "blinded" if args.blinded else "unblinded",
                            args.samples, args.seed)
            if args.output:
                with args.output.open("x", encoding="ascii") as file:
                    file.write(trace)
        else:
            trace = args.trace.read_text(encoding="ascii")
        peak = summarize(trace)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"Timing check error\n{error}\n")
    if peak >= THRESHOLD:
        print("Screening threshold reached. Repeat under controlled conditions.")
        return 1
    print("Measured differences are below the screening threshold.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
