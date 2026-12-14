#!/usr/bin/env python3
"""Require every instrumented production line and branch to be exercised."""

import argparse
import gzip
import json
from pathlib import Path
import subprocess
import tempfile


def gcov_files(notes, directory):
    if not notes.with_suffix(".gcda").is_file():
        raise SystemExit(f"No coverage counters for {notes}. Run CTest first.")
    subprocess.run(
        ["gcov", "--branch-probabilities", "--json-format", str(notes)],
        cwd=directory, stdout=subprocess.DEVNULL, check=True,
    )
    report = Path(directory, notes.stem + ".gcov.json.gz")
    with gzip.open(report, "rt", encoding="utf-8") as encoded:
        return json.load(encoded)["files"]


def production_notes(build):
    for target in ("secp521r1", "secp521r1_arithmetic", "secp521r1_group"):
        directory = build / "CMakeFiles" / f"{target}.dir" / "src"
        notes = sorted(directory.glob("*.gcno"))
        if not notes:
            raise SystemExit(f"No coverage instrumentation in {directory}")
        yield from notes


def retry_counts(build, directory, source):
    notes = build / "CMakeFiles/test_sign_retry.dir/src/secp521r1.c.gcno"
    report, = (f for f in gcov_files(notes, directory) if Path(f["file"]) == source)
    source_lines = source.read_text(encoding="utf-8").splitlines()
    return {
        line["line_number"]: line["branches"]
        for line in report["lines"]
        if source_lines[line["line_number"] - 1].strip() == "if (disclose_retry_result(success)) {"
    }


def check_coverage(build, directory, sources):
    signing_source = sources / "secp521r1.c"
    retries = retry_counts(build, directory, signing_source)
    lines = branches = 0
    uncovered = []
    for notes in production_notes(build):
        files = gcov_files(notes, directory)
        if not any(Path(f["file"]) == sources / notes.stem and f["lines"] for f in files):
            raise SystemExit(f"No production coverage data in {notes}")
        for f in files:
            path = Path(f["file"])
            if not path.is_relative_to(sources):
                continue
            for line in f["lines"]:
                number = line["line_number"]
                location = f"src/{path.relative_to(sources)}:{number} ({notes.stem})"
                lines += 1
                if line["count"] == 0:
                    uncovered.append(f"{location}: line")
                outcomes = line["branches"]
                if path == signing_source and number in retries:
                    # The special test compiles the same decisions with an injected nonce.
                    # Require it to take every outcome on each of those lines.
                    observed = retries[number]
                    if len(outcomes) != len(observed) or any(not branch["count"] for branch in observed):
                        uncovered.append(f"{location}: ECDSA nonce retry")
                    else:
                        outcomes = observed
                for index, branch in enumerate(outcomes):
                    branches += 1
                    if branch["count"] == 0:
                        uncovered.append(f"{location}: branch outcome {index + 1}")

    print(f"Checked {lines} instrumented lines and {branches} branch outcomes.")
    for location in uncovered:
        print(f"Uncovered {location}")
    return bool(uncovered)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="GCC CMake Debug build with --coverage after CTest")
    args = parser.parse_args()
    sources = Path(__file__).resolve().parents[1] / "src"
    with tempfile.TemporaryDirectory() as directory:
        return check_coverage(args.build.resolve(), directory, sources)


if __name__ == "__main__":
    raise SystemExit(main())
