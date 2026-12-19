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
        ("field_portable.c", "++i", "+/**/+i", "model source pin changed"),
        ("field.c", "TOP_BITS = 9", "TOP_BITS = 8", "modeled dimension or type changed"),
        ("field_portable.c", "PACKED_BITS = 29", "PACKED_BITS = 29 + 1", "modeled dimension or type changed"),
        ("field.h", "FE_WIDE_LIMBS = 9", "FE_WIDE_LIMBS = 90", "modeled dimension or type changed"),
        ("field.h", "enum { FE_WIDE_LIMBS = 9 };",
         "enum { FE_WIDE_LIMBS = 90 }; static inline void probe(void) { enum { FE_WIDE_LIMBS = 9 }; }",
         "modeled dimension or type changed"),
        ("field.h", "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)",
         "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1) + 1", "modeled dimension or type changed"),
        ("field.h", "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)",
         "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)\v+ 1", "modeled dimension or type changed"),
        ("field.h", "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)",
         "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)\f+ 1", "modeled dimension or type changed"),
        ("field_portable.c", "}\n\nenum { PACKED_HALF_LIMBS",
         "}/*\n\n*/enum { PACKED_HALF_LIMBS", None),
        ("field_portable.c", "}\n\nvoid fe_add", "}/*\n\n*/void fe_add", None),
        ("field_portable.c", "++i", "++/**/i", None),
        ("field_portable.c", "PACKED_BITS = 29", "PACKED_BITS/**/ = 29", None),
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
                passed = result.returncode == 0
                if message is None:
                    correct = passed
                else:
                    correct = not passed and message in result.stderr
                if not correct:
                    raise RuntimeError(f"mutation accepted or rejected for unexpected reason: {filename}\n"
                                       f"{result.stdout}{result.stderr}")
            finally:
                path.write_text(original)
            outcome = "comment preserved" if message is None else "altered arithmetic rejected"
            print(f"{filename}: {outcome}")


if __name__ == "__main__":
    main()
