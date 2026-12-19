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
    pin = "model source pin changed"
    mask_function = (
        "static inline uint32_t limbs_mask(uint32_t flag) {\n"
        "    /* Reload the expanded mask to keep the compiler from substituting a\n"
        "     * secret-dependent branch for a mask known to be all ones or zero. */\n"
        "    volatile uint32_t mask = 0u - flag;\n"
        "    return mask;\n"
        "}"
    )
    cases = [
        ("field_portable_columns.inc", "(uint64_t)x[0] * y[0]",
         "(uint64_t)x[0] * y[1]", "generated convolution coefficient mismatch"),
        ("field_wide_columns.inc", "(uint128)x[0] * y[0]",
         "(uint128)(x[0] << 63) * y[0]", "generated pre-cast shift"),
        ("field_portable_columns.inc", "out[10] =", "out[010] =", "unexpected column assignment"),
        ("field_portable_columns.inc", "out[0] =", "// comment??/\n    out[0] =",
         "unsupported C trigraph in generated source"),
        ("field_wide.c", "out[8] = cross[4] + high[0];",
         "out[8] = cross[4] + high[1];", pin),
        ("scalar.c", "0x79a995c7u", "0x79a995c6u", pin),
        ("field_portable.c", "++i", "+/**/+i", pin),
        ("field.c", "TOP_BITS = 9", "TOP_BITS = 8", pin),
        ("field_portable.c", "PACKED_BITS = 29", "PACKED_BITS = 29 + 1", pin),
        ("field.h", "FE_WIDE_LIMBS = 9", "FE_WIDE_LIMBS = 90", pin),
        ("field.h", "enum { FE_WIDE_LIMBS = 9 };",
         "enum { FE_WIDE_LIMBS = 90 }; static inline void probe(void) { enum { FE_WIDE_LIMBS = 9 }; }",
         pin),
        ("field.h", "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)",
         "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1) + 1", pin),
        ("field.h", "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)",
         "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)\v+ 1", pin),
        ("field.h", "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)",
         "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)\f+ 1", pin),
        # The old lexical matcher could find the reviewed declaration or
        # function in an inactive #if branch instead of the compiled one.
        ("limbs.h", "enum { LIMB_BITS = 32, LIMB_COUNT = 17, LIMB_BYTES = 66 };",
         "#if 0\nenum { LIMB_BITS = 32, LIMB_COUNT = 17, LIMB_BYTES = 66 };\n#else\n"
         "enum { LIMB_BITS = 32, LIMB_COUNT = 18, LIMB_BYTES = 66 };\n#endif", pin),
        ("limbs.h", mask_function,
         "#if 0\n" + mask_function + "\n#else\n#define limbs_mask(flag) (UINT32_MAX)\n#endif", pin),
        ("field.h", "typedef struct {\n    uint64_t limb[FE_WIDE_LIMBS];\n} fe;",
         "typedef struct {\n#define uint64_t uint32_t\n    uint64_t limb[FE_WIDE_LIMBS];"
         "\n#undef uint64_t\n} fe;", pin),
        ("group.c", "fe_mul(&entry->y, &entry->y, &factor3);",
         "fe_mul(&entry->y, &entry->y, &factor2);", pin),
        ("group.c", "fe_mul(&sum->z, &a->z, ratio);",
         "fe_mul(&sum->z, &a->z, &h);", pin),
        ("scalar.c", "bytes[SCALAR_BLINDED_BYTES - 1 - i] =",
         "bytes[i] =", pin),
        ("x86_64/group_native.inc", "negative & UINT64_C(0x1ff)",
         "negative & UINT64_C(0xff)", pin),
        # Every handwritten edit requires review, even if it is benign.
        ("field_portable.c", "}\n\nenum { PACKED_HALF_LIMBS",
         "}/*\n\n*/enum { PACKED_HALF_LIMBS", pin),
        ("field_portable.c", "++i", "++/**/i", pin),
        # The generated-column statements are checked directly, so
        # harmless comments in their grammar remain accepted.
        ("field_portable_columns.inc", "(uint64_t)x[0] * y[0]",
         "/* product */ (uint64_t)x[0] * y[0]", None),
        ("field_wide_columns.inc", "(uint128)x[0] * y[0]",
         "(uint128)x[0] /* product */ * y[0]", None),
    ]
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "src"
        shutil.copytree(ROOT / "src", source)
        command = [sys.executable, str(CHECKER), "--root", directory]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        for filename, old, new, message in cases:
            path = source / filename
            original = path.read_bytes()
            old_bytes, new_bytes = old.encode(), new.encode()
            if old_bytes not in original:
                raise RuntimeError(f"mutation target missing in {filename}")
            path.write_bytes(original.replace(old_bytes, new_bytes, 1))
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
                path.write_bytes(original)
            outcome = "comment preserved" if message is None else "source change rejected"
            print(f"{filename}: {outcome}")


if __name__ == "__main__":
    main()
