"""Run a P-521 fuzzer with a reproducible temporary corpus."""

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
        for flags in (0, 16, 32, 48, 64, 80):
            yield bytes([mode | flags]) + one + other + digest
        yield bytes([mode | 16]) + zero + other + digest
        yield bytes([mode | 24]) + oversized + other + digest
        yield bytes([mode | 24]) + one + oversized + digest
        yield bytes([mode | 16]) + one + zero + digest


def main():
    binary = str(Path(sys.argv[1]).resolve())
    arguments = sys.argv[2:]
    if arguments[:1] == ["--operations"]:
        seeds = operation_seeds()
        arguments = arguments[1:]
    else:
        seeds = encoding_seeds()
    with tempfile.TemporaryDirectory(prefix="secp521r1-fuzz-") as corpus:
        for seed in sorted(set(seeds)):
            (Path(corpus) / hashlib.sha256(seed).hexdigest()).write_bytes(seed)
        return subprocess.call([binary, *arguments, corpus])


if __name__ == "__main__":
    sys.exit(main())
