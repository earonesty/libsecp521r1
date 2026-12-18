"""Run a P-521 fuzzer with reproducible seeds and an optional persistent corpus."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


def encoding_seeds():
    vectors = Path(__file__).resolve().parents[1] / "tests" / "vectors"
    fixtures = ("ecdh", "ecdsa-der", "ecdsa-compact")
    for fixture in fixtures:
        records = (vectors / f"wycheproof-p521-{fixture}.txt").read_text(encoding="ascii")
        for line in records.splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            encoded = fields[2] if fixture == "ecdh" else fields[-1]
            if encoded != "-":
                record = bytes.fromhex(encoded)
                yield record
                if fixture == "ecdh" and len(record) >= 67 and record[0] in (2, 3, 4):
                    yield record[1:67]


def operation_seeds():
    one = (1).to_bytes(66, "big")
    other = (13).to_bytes(66, "big")
    zero = bytes(66)
    oversized = bytes([255]) * 66
    digest = bytes(range(96))
    for mode in range(4):
        for flags in (0, 16, 32, 48, 64, 80, 144, 208):
            yield bytes([mode | flags]) + one + other + digest
        yield bytes([mode | 16]) + zero + other + digest
        yield bytes([mode | 24]) + oversized + other + digest
        yield bytes([mode | 24]) + one + oversized + digest
        yield bytes([mode | 16]) + one + zero + digest


def run(binary, corpus, seeds, arguments):
    corpus.mkdir(parents=True, exist_ok=True)
    for seed in sorted(set(seeds)):
        (corpus / hashlib.sha256(seed).hexdigest()).write_bytes(seed)
    return subprocess.call([str(binary.resolve()), *arguments, str(corpus.resolve())])


def main():
    # Single-dash options belong to libFuzzer, including -help=1.
    parser = argparse.ArgumentParser(description=__doc__, add_help=False)
    parser.add_argument("--help", action="help", help="show this help message and exit")
    parser.add_argument("binary", type=Path)
    parser.add_argument("--operations", action="store_true")
    parser.add_argument("--corpus", type=Path, help="reuse and grow this corpus across runs")
    args, arguments = parser.parse_known_args()
    target = "operations" if args.operations else "encodings"
    seeds = list(operation_seeds() if args.operations else encoding_seeds())
    regressions = Path(__file__).resolve().parents[1] / "tests" / "fuzz-regressions" / target
    try:
        regression_files = list(regressions.iterdir())
    except FileNotFoundError:
        regression_files = []
    seeds.extend(path.read_bytes() for path in regression_files if path.is_file())
    if args.corpus is not None:
        return run(args.binary, args.corpus, seeds, arguments)
    with tempfile.TemporaryDirectory(prefix="secp521r1-fuzz-") as corpus:
        return run(args.binary, Path(corpus), seeds, arguments)


if __name__ == "__main__":
    sys.exit(main())
