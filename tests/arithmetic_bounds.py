#!/usr/bin/env python3
"""Check that the arithmetic checker rejects altered generated/source formulas."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools/check-arithmetic-bounds.py"


def main():
    cases = [
        ("field_portable_columns.inc", "(uint64_t)x[0] * y[0]",
         "(uint64_t)x[0] * y[1]", "generated convolution coefficient mismatch"),
        ("field_wide_columns.inc", "(uint128)x[0] * y[0]",
         "(uint128)(x[0] << 63) * y[0]", "generated pre-cast shift"),
        ("field_wide.c", "out[8] = cross[4] + high[0];",
         "out[8] = cross[4] + high[1];", "model source pin changed"),
        ("scalar.c", "0x79a995c7u", "0x79a995c6u", "Montgomery inverse constant mismatch"),
    ]
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "src"
        shutil.copytree(ROOT / "src", source)
        command = [sys.executable, str(CHECKER), "--root", directory]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        for filename, old, new, message in cases:
            path = source / filename
            original = path.read_text()
            if old not in original:
                raise RuntimeError(f"mutation target missing in {filename}")
            path.write_text(original.replace(old, new, 1))
            try:
                result = subprocess.run(command, text=True, capture_output=True)
                if result.returncode == 0 or message not in result.stderr:
                    raise RuntimeError(f"mutation accepted or rejected for unexpected reason: {filename}\n"
                                       f"{result.stdout}{result.stderr}")
            finally:
                path.write_text(original)
            print(f"{filename}: altered arithmetic rejected")


if __name__ == "__main__":
    main()
