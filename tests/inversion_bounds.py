#!/usr/bin/env python3
"""Verify the inversion model's production-source guards."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools/check-inversion-bounds.py"


def main():
    mutations = [
        ("inverse.c", "BATCH_STEPS = 59", "BATCH_STEPS = 58"),
        ("inverse.c", "negative_delta = (inv_word)0 - 1", "negative_delta = (inv_word)0"),
        ("inverse.c", "swap = positive & odd", "swap = positive | odd"),
        ("inverse.c", "m1 -= (inv_digit)", "m1 += (inv_digit)"),
        ("inverse.c", "shift_sum(second)", "shift_sum(first)"),
        ("inverse.c", "pass < 2", "pass < 1"),
        ("inverse.c", "negative_mask(gcd_top)", "negative_mask(-gcd_top)"),
        ("inverse.c", "#ifdef SECP521R1_FIELD_WIDE", "#ifdef SECP521R1_OTHER"),
        ("inverse.c", "enum { DIGIT_BITS = 62, BATCH_STEPS = 59, WORD_BITS = 64 };",
         "#if 0\nenum { DIGIT_BITS = 62, BATCH_STEPS = 59, WORD_BITS = 64 };\n#else\n"
         "enum { DIGIT_BITS = 62, BATCH_STEPS = 58, WORD_BITS = 64 };\n#endif"),
        ("inverse.c", "BATCH_STEPS = 59, WORD_BITS = 64 };",
         "BATCH_STEPS = 59, WORD_BITS = 64 };\n#define BATCH_STEPS 58"),
        ("inverse.h", "uint64_t modulus_inverse", "uint32_t modulus_inverse"),
        ("clear.h", "#if defined(__GNUC__)", "#if 0"),
        ("field.c", "prime, UINT64_MAX", "prime, UINT64_MAX - 1"),
        ("field.h", "FE_WIDE_LIMBS = 9", "FE_WIDE_LIMBS = 10"),
        ("scalar.c", "0x22d0a33286566a39", "0x22d0a33286566a38"),
        ("scalar.c", "0x91386409u", "0x9138640bu"),
        ("limbs.h", "LIMB_COUNT = 17", "LIMB_COUNT = 18"),
        ("limbs.h", "enum { LIMB_BITS = 32, LIMB_COUNT = 17, LIMB_BYTES = 66 };",
         "#if 0\nenum { LIMB_BITS = 32, LIMB_COUNT = 17, LIMB_BYTES = 66 };\n#else\n"
         "enum { LIMB_BITS = 32, LIMB_COUNT = 18, LIMB_BYTES = 66 };\n#endif"),
        # Even benign source edits require review of model correspondence.
        ("inverse.c", "BATCH_STEPS = 59", "BATCH_STEPS/**/ = 59"),
        ("inverse.c", "++i", "++/**/i"),
        ("inverse.c", "++i", "+/**/+i"),
    ]
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "src"
        shutil.copytree(ROOT / "src", source)
        command = [sys.executable, str(CHECKER), "--root", directory]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        for filename, old, new in mutations:
            path = source / filename
            original = path.read_bytes()
            old_bytes, new_bytes = old.encode(), new.encode()
            if old_bytes not in original:
                raise RuntimeError(f"mutation target missing in {filename}: {old}")
            path.write_bytes(original.replace(old_bytes, new_bytes, 1))
            try:
                result = subprocess.run(command, text=True, capture_output=True)
                diagnostic = f"{filename}: inversion model source pin changed"
                if result.returncode == 0 or diagnostic not in result.stderr:
                    raise RuntimeError(f"unexpected model guard response: {filename}: {old}\n"
                                       f"{result.stdout}{result.stderr}")
            finally:
                path.write_bytes(original)
            print(f"{filename}: source change rejected")


if __name__ == "__main__":
    main()
