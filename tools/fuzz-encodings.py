"""Run the encoding fuzzer with seeds from the offline Wycheproof fixtures."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


def seeds():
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


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="secp521r1-fuzz-") as corpus:
        for seed in sorted(set(seeds())):
            (Path(corpus) / hashlib.sha256(seed).hexdigest()).write_bytes(seed)
        return subprocess.call([binary, *sys.argv[2:], corpus])


if __name__ == "__main__":
    sys.exit(main())
