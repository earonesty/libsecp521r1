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
        data = json.load(encoded)
    compilation_directory = Path(data["current_working_directory"])
    return [((compilation_directory / entry["file"]).resolve(), entry["lines"]) for entry in data["files"]]


def production_notes(build):
    for target in ("secp521r1", "secp521r1_arithmetic", "secp521r1_group"):
        directory = build / "CMakeFiles" / f"{target}.dir" / "src"
        notes = sorted(directory.glob("*.gcno"))
        if not notes:
            raise SystemExit(f"No coverage instrumentation in {directory}")
        yield from notes


def check_coverage(build, directory, sources):
    lines = branches = 0
    uncovered = []
    for notes in production_notes(build):
        files = gcov_files(notes, directory)
        if not any(path == sources / notes.stem and file_lines for path, file_lines in files):
            raise SystemExit(f"No production coverage data in {notes}")
        for path, file_lines in files:
            if not path.is_relative_to(sources):
                continue
            for line in file_lines:
                number = line["line_number"]
                location = f"src/{path.relative_to(sources)}:{number} ({notes.stem})"
                lines += 1
                if line["count"] == 0:
                    uncovered.append(f"{location}: line")
                for index, branch in enumerate(line["branches"]):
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
