#!/usr/bin/env python3
"""Check actual carry steps and digit extraction with CBMC on both backends."""

import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def row(source, count, operand, accumulator):
    """Abstract just the widened word product by its complete unsigned interval."""
    inner = f"for (j = 0; j < {count}; ++j) {{"
    before, body = source.split(inner, 1)
    cell, after = body.split("}", 1)
    product = f"({accumulator}){operand}"
    if cell.count(product) != 1:
        raise ValueError(f"expected exactly one widened {product} in the inner loop")
    return before, cell.replace(product, "term"), after


def generate(wide):
    if wide:
        kernel = (SRC / "scalar_wide.inc").read_text()
        inverse = re.search(r"const uint64_t inverse = UINT64_C\(0x[0-9a-f]+\);", kernel)[0]
        count = "SCALAR_WIDE_WORDS"
        accumulator = "scalar_uint128"
        _, multiply, reduction = row(kernel, count, "x[i] * y[j]", accumulator)
        operand = "factor * modulus[j]"
    else:
        kernel = (SRC / "scalar.c").read_text()
        inverse = ""
        count = "LIMB_COUNT"
        accumulator = "uint64_t"
        _, multiply, _ = row((SRC / "limbs.h").read_text(), count, "a[i] * b[j]", accumulator)
        reduction = kernel
        operand = "factor * order.limb[j]"

    # These loops have straight-line bodies and one carry-out statement.
    # Keep the production indices, casts and shifts intact.
    prefix, correction, suffix = row(reduction, count, operand, accumulator)
    outer = f"for (i = 0; i < {count}; ++i) {{"
    factor = prefix.rsplit(outer, 1)[1].split(f"{accumulator} acc = 0;", 1)
    factor_code = factor[0] + re.sub(r"/\*.*?\*/", "", factor[1], flags=re.S)
    # Multiplication modulo the word radix is a permutation because the
    # inverse is odd. Check the mask for every possible wrapped product.
    expression = "product[i] * " + ("inverse" if wide else "montgomery_factor")
    if factor_code.count(expression) != 1:
        raise ValueError("unexpected correction factor expression")
    factor_code = factor_code.replace(expression, "wrapped")
    tail, quotient = suffix.split("}", 1)
    quotient = quotient.split("scalar_reduce_once(out, ", 1)
    if wide:
        loop = quotient[0].split("for (i = 0; i < LIMB_COUNT; ++i)", 1)[1]
        extract = "uint32_t quotient[LIMB_COUNT]; for (i = 0; i < LIMB_COUNT; ++i)" + loop
    else:
        extract = "const uint32_t *quotient = " + quotient[1].split(");", 1)[0] + ";"

    return f"""
#define COUNT {count}
typedef {"uint64_t" if wide else "uint32_t"} word;
typedef {accumulator} accumulator;
#define INVERSE {"inverse" if wide else "montgomery_factor"}
#define DECLARE_INVERSE {inverse}
#define MULTIPLY_CELL() do {{ {" ".join(multiply.split())} }} while (0)
#define CORRECT_CELL() do {{ {" ".join(correction.split())} }} while (0)
#define CORRECT_TAIL() do {{ {" ".join(tail.split())} }} while (0)
#define FACTOR_CODE {" ".join(factor_code.split())}
#define EXTRACT {" ".join(extract.split())}
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        for wide in (False, True):
            Path(tmp, "schedule.inc").write_text(generate(wide))
            options = ["-DSECP521R1_WIDE_SCALAR"] if wide else []
            for function in ("check_cells", "check_factor", "check_quotient"):
                print(f"{'wide' if wide else 'portable'}: {function}", flush=True)
                subprocess.run(["cbmc", "-I", tmp, *options, "tests/montgomery.c",
                                "--function", function, "--unwind", "36",
                                "--unwinding-assertions", "--drop-unused-functions", "--verbosity", "4"],
                               cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
