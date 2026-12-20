#!/usr/bin/env python3
"""Check the integer model of the P-521 fixed-schedule inversion.

Exact source-file pins bind the reviewed model to inverse.c, its callers,
and its input representation. The integer identities and bounds are checked
without sampling secret inputs. The Bernstein–Yang termination theorem is
an external mathematical assumption.
"""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re


P = (1 << 521) - 1
N = int("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16)
ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


# Pin complete reviewed inversion inputs, including dependencies and
# preprocessing directives. Source edits, including comments, require
# reviewing the model correspondence and refreshing the appropriate pin.
SOURCE_PINS = {
    "clear.h": "c603b548a327d6c4073a625dc47237167350b141f39fa9f27694eab0761dc91a",
    "field.c": "960863cbe579bdf6513ef4903dcb428bdaee65ffde01fa68a670d6498a021970",
    "field.h": "95510770f5d05c52978cc2940a7dd2a6542def30f6ec60783d7b69e1f52592fd",
    "field_portable.c": "71f13b67c548df2d489a010405db1faeec4bd13819eda894d83684f3a18d330b",
    "field_wide.c": "360da6af08feb50c73532477a3f067168fa75ba468935d8805b094cef5429a47",
    "inverse.c": "9e52687b4a006ffe539891f77b32f07acd32154722065f8b1b44cea0152ac9eb",
    "inverse.h": "9e94c847b12c46ebc3893472fc8121184bad0fc5be993bf689dbb5c20839c677",
    "limbs.h": "10999c2af7be8ffb156255934d35bb78857c623980e83fbb2e63ea8695c7ca88",
    "scalar.c": "bd42ff48f6d65e6fa64a6e2cb2af90aaa12ac2df7dea25daa40a1b5269f2edf8",
    "scalar.h": "22df203a73520db2e46f8eee2d19324d7fadb8a3fa446f8080ad55516e1f16dc",
    "scalar_wide.inc": "bc7d14c36e02e3764ed9a75231792bc06848f64704050ec92001bcf01757308a",
    "x86_64/field_words.h": "827df9297deabf064985f317284bd9475c9a95e1279d496a0ddc67c6e78ebf56",
}


def check_source(source):
    for filename, expected in SOURCE_PINS.items():
        actual = hashlib.sha256((source / filename).read_bytes()).hexdigest()
        require(actual == expected, f"{filename}: inversion model source pin changed; review model correspondence")

    # Extract constants from the reviewed files only after verifying every
    # exact byte. These expressions match their pinned declarations.
    declaration = "enum { LIMB_BITS = 32, LIMB_COUNT = 17, LIMB_BYTES = 66 };"
    require(declaration in (source / "limbs.h").read_text(), "inversion input word layout changed")
    field = (source / "field.c").read_text()
    scalar = (source / "scalar.c").read_text()
    field_words = re.search(r"prime\[FE_LIMBS\]\s*=\s*\{([^{}]+)\}", field)
    scalar_words = re.search(r"static const scalar order\s*=\s*\{\{([^{}]+)\}\}", scalar)
    require(field_words is not None and scalar_words is not None, "inversion modulus definitions missing")
    for match, expected in ((field_words, P), (scalar_words, N)):
        words = [int(word.strip().replace("UINT32_MAX", "0xffffffff").rstrip("uU"), 0)
                 for word in match[1].split(",") if word.strip()]
        require(len(words) == 17 and all(0 <= word < 1 << 32 for word in words),
                "inversion modulus word layout")
        require(sum(word << (32 * i) for i, word in enumerate(words)) == expected,
                "inversion modulus constant mismatch")

    require("inverse_fixed(words, words, prime, UINT64_MAX);" in field,
            "inversion field inverse constant missing")
    factor = re.search(r"inverse_fixed\(raw\.limb, raw\.limb, order\.limb, UINT64_C\((0x[0-9a-f]+)\)\);", scalar)
    require(factor is not None, "inversion scalar inverse constant missing")
    return ((P, (1 << 64) - 1), (N, int(factor[1], 16)))


def plus(a, b):
    return tuple(x + y for x, y in zip(a, b))


def times(a, k):
    return tuple(k * x for x in a)


def step_matrices():
    """Expand the masked C updates for all sign/parity branches.

    The coefficients represent the two original rows of the transition.
    Multiplying the new f row by two accounts for the shared denominator.
    """
    f, g = (1, 0), (0, 1)
    matrices = []
    for positive in (False, True):
        for odd in (False, True):
            swap = positive and odd
            sign = -1 if positive else 1

            # q += mask(u or -u); r += mask(v or -v)
            # u = (u + (q & swap)) << 1, likewise for v.
            lower = plus(g, times(f, sign * odd))
            upper = times(plus(f, times(lower, swap)), 2)
            expected = ((0, 2), (-1, 1)) if swap else ((2, 0), (int(odd), 1))
            require((upper, lower) == expected, "divstep transition polynomial")
            matrices.append((upper, lower))

            # negative_delta = (negative_delta ^ swap) - 1 - swap
            # With all-ones swap, ~x = -x-1 modulo the word radix.
            delta, negative_delta = (1, 0), (-1, 0)
            xor = plus(times(negative_delta, -1), (0, -1)) if swap else negative_delta
            actual_delta = plus(xor, (0, -1 + int(swap)))
            reference_delta = plus(times(delta, -1 if swap else 1), (0, 1))
            require(actual_delta == times(reference_delta, -1), "negative delta affine transition")

            # f starts odd. g's selected numerator is always divisible by
            # two, and the chosen new f stays odd.
            require((lower[0] + lower[1] * odd) % 2 == 0, "divstep numerator parity")
            require((upper[0] // 2 + upper[1] // 2 * odd) % 2 == 1, "divstep odd f")
            require(upper[0] * lower[1] - upper[1] * lower[0] == 2, "divstep determinant")
            require(all(sum(abs(x) for x in row) <= 2 for row in (upper, lower)),
                    "divstep nonexpanding pair and transition row norm")
    return matrices


def check_word_conversion(input_bits, output_bits, input_count, output_count, buffer_bits):
    """Track every source bit through the import/export loop's shift and mask."""
    available, index = 0, 0
    buffer = []
    destinations = []
    for _ in range(output_count):
        while available < output_bits:
            present = input_count * input_bits >= output_count * output_bits or index < input_count
            require(not present or index < input_count, "inversion conversion source read")
            require(available + input_bits <= buffer_bits, "inversion conversion buffer capacity")
            buffer.extend([index * input_bits + bit if present else None for bit in range(input_bits)])
            index += 1
            available += input_bits
        destinations.extend(buffer[:output_bits])
        buffer = buffer[output_bits:]
        available -= output_bits
        require(len(buffer) == available, "inversion conversion buffer position")
    # The input is a normalized, nonnegative value of at most 521 bits.
    expected = list(range(521)) + [None] * (output_bits * output_count - 521)
    actual = [bit if bit is not None and bit < 521 else None for bit in destinations]
    require(actual == expected, "inversion conversion bit mapping")


def check_carry_identity(radix, digits):
    # Write the per-digit recurrence as
    #   S_i + carry_{i-1} = residue_i + B*carry_i.
    # Each S_i is the linear combination of the source digits and the
    # optional modulus correction. Multiply by B^i and sum. All internal
    # carries must cancel, leaving the full source sum equal to the shifted
    # output and the discarded low residue. apply's low residue is zero.
    recurrence = Counter()
    for i in range(digits):
        weight = radix ** i
        recurrence[("source", i)] += weight
        if i:
            recurrence[("carry", i - 1)] += weight
        recurrence[("residue", i)] -= weight
        recurrence[("carry", i)] -= radix * weight
    actual = {key: value for key, value in recurrence.items() if value}
    expected = {("source", i): radix ** i for i in range(digits)}
    expected.update({("residue", i): -radix ** i for i in range(digits)})
    expected[("carry", digits - 1)] = -radix ** digits
    require(actual == expected, "inversion carry equation telescoping")
    # apply outputs residues 1..D-1 in slots 0..D-2 and the final carry
    # in slot D-1. normalize instead preserves residue_0 and the complete
    # signed top digit (residue_last + B*carry_last).


def check_coefficient_bounds(modulus, inverse, radix, digits, word_bits):
    require(modulus * inverse % radix == 1, "inversion positive modulus inverse")
    # For row coefficients u,v with |u|+|v| <= B, the sign correction is
    # c = u*I[a<0] + v*I[b<0]. k = c - residue where residue is the
    # low radix digit of inverse*first+c.
    correction_min, correction_max = -2 * radix + 1, radix
    require(-(1 << (word_bits - 1)) <= correction_min <= correction_max < 1 << (word_bits - 1),
            "inversion signed modulus correction")
    # The numerator equals first + m*c - m*((inverse*first+c) mod B).
    # Its coefficients modulo B are identically zero; discarding whole
    # multiples of B in the intermediate unsigned multiplication is valid.
    first, correction = (1, 0), (0, 1)
    residue = plus(times(first, inverse), correction)
    corrected = plus(first, times(plus(correction, times(residue, -1)), modulus))
    require(all(coefficient % radix == 0 for coefficient in corrected),
            "inversion low-bit modulus cancellation")

    # The shifted inputs a+m*I[a<0], b+m*I[b<0] lie in (-m,m)
    # if a,b lie in (-2m,m). Bound their linear combination by the
    # transition's row norm, then subtract the nonnegative residue*m.
    linear_bound = radix * (modulus - 1)
    minimum = -linear_bound - (radix - 1) * modulus
    maximum = linear_bound
    require(-2 * radix * modulus < minimum <= maximum < radix * modulus,
            "inversion coefficient interval is inductive")

    # All source digits, including signed top digits, have magnitude < B.
    top_weight = radix ** (digits - 1)
    top_min = (-2 * modulus + 1) // top_weight
    top_max = (modulus - 1) // top_weight
    require(-radix < top_min <= top_max < radix, "inversion signed top digit")
    require(modulus // top_weight < radix, "inversion modulus top digit")

    # Row-norm bound also controls the two products during each
    # accumulation. Bound the additional modulus product and incoming carry.
    product_bound = radix * (radix - 1)
    modulus_product_bound = (2 * radix - 1) * (radix - 1)
    carry_bound = 3 * radix
    sum_bound = product_bound + modulus_product_bound + carry_bound
    require(sum_bound < 3 * radix ** 2 < 1 << (2 * word_bits - 1),
            "inversion signed double-word accumulation")
    require((sum_bound + radix - 1) // radix <= carry_bound,
            "inversion carry bound is inductive")
    # The returned top carry fits the signed digit by the telescoping
    # identity and output value bounds; its isolated accumulator bound is
    # intentionally weaker than the signed digit width.
    require(-(1 << (word_bits - 1)) <= top_min and top_max < 1 << (word_bits - 1),
            "inversion final top digit cast")


def check_normalization(modulus, radix, digits, word_bits):
    # First add m only to a negative representative of (-2m,m).
    for low, high, correction in ((-2 * modulus + 1, -1, modulus), (0, modulus - 1, 0)):
        low, high = low + correction, high + correction
        for negate in (False, True):
            start, end = (-high, -low) if negate else (low, high)
            require(-modulus < start <= end < modulus, "inversion first normalization pass")
            # Second add m only to the negative part of the interval.
            if start < 0:
                require(0 <= start + modulus <= min(end, -1) + modulus < modulus,
                        "inversion negative normalization")
            if end >= 0:
                require(0 <= max(start, 0) <= end < modulus, "inversion positive normalization")

    # Low digits have [0,B-1] range and the modulus digits also fit.
    # After addition, the no-negate carry is 0 or 1, while the negate
    # carry is -2..0. Sign-specific bounds avoid spurious signed overflow.
    signed_min, signed_max = -(1 << (word_bits - 1)), (1 << (word_bits - 1)) - 1
    for negate, carry_min, carry_max in ((False, 0, 1), (True, -2, 0)):
        low, high = (-(2 * radix - 2), 0) if negate else (0, 2 * radix - 2)
        low += carry_min
        high += carry_max
        require(signed_min <= low <= high <= signed_max, "inversion normalization low-digit range")
        require(carry_min <= low // radix <= high // radix <= carry_max,
                "inversion normalization carry range")
    top_weight = radix ** (digits - 1)
    top_bound = (3 * modulus + top_weight - 1) // top_weight + 2
    require(top_bound <= signed_max, "inversion normalization signed top digit range")


def check_backend(word_bits, digit_bits, steps, moduli):
    modulus_bits = 521
    step_bound = (49 * modulus_bits + 57) // 17
    # The rounded batch count exceeds even the ceiling of the theorem's
    # rational bound, regardless of floor/ceiling notation in the reference.
    batches = (step_bound + steps - 1) // steps
    total_steps = batches * steps
    require(total_steps * 17 >= 49 * modulus_bits + 57, "inversion fixed schedule")
    require(1 + total_steps < 1 << (word_bits - 1), "inversion signed delta bound")

    radix = 1 << digit_bits
    digits = (modulus_bits + digit_bits - 1) // digit_bits
    require(digits * digit_bits >= modulus_bits and digit_bits < word_bits, "inversion digit layout")
    scale = 1 << (digit_bits - steps)
    matrices = step_matrices()
    row_bound = scale
    for i in range(steps):
        # Inductive norm for every possible divstep transition product.
        row_bound *= max(sum(map(abs, row)) for matrix in matrices for row in matrix)
        require(row_bound < 1 << (word_bits - 1), "inversion signed transition coefficient")
        # Initially f/g are known modulo 2^digit_bits. One bit of precision
        # is consumed per step. Unsigned word additions agree modulo the
        # remaining precision, and shifting an even numerator loses one bit.
        precision = digit_bits - i
        require(precision >= 1 and word_bits >= precision, "inversion low-word precision")
        # The logical shift can differ from the signed mathematical
        # quotient only by a multiple of the retained low-bit modulus.
        require((1 << (word_bits - 1)) % (1 << (precision - 1)) == 0,
                "inversion divstep quotient precision")
    require(row_bound == radix, "inversion batched transition denominator")

    # signed_word and the two floor-shift helpers operate with signed
    # operands reconstructed from unsigned residues. The latter subtracts
    # 2^(width-digit_bits) only when the sign bit was set. Both shifted
    # magnitudes are representable in their target signed type.
    for width in (word_bits, 2 * word_bits):
        shifted_maximum = ((1 << width) - 1) >> digit_bits
        correction = 1 << (width - digit_bits)
        require(shifted_maximum < correction < 1 << (width - 1),
                "inversion signed floor-shift range")
        require(correction * radix == 1 << width, "inversion signed floor-shift identity")

    check_word_conversion(32, digit_bits, 17, digits, 2 * word_bits)
    check_word_conversion(digit_bits, 32, digits, 17, 2 * word_bits)
    check_carry_identity(radix, digits)
    for modulus, inverse in moduli:
        require(modulus.bit_length() == modulus_bits and modulus & 1, "inversion theorem input modulus")
        require(modulus ** 2 + 4 * (modulus - 1) ** 2 <= 5 * (1 << (2 * modulus_bits)),
                "inversion theorem input magnitude")
        check_coefficient_bounds(modulus, inverse, radix, digits, word_bits)
        check_normalization(modulus, radix, digits, word_bits)
        # Zero gives no swaps. The first matrix row doubles at every step,
        # becoming (B,0), so f=m and d=0 are fixed after each batch.
        first_row = times((scale, 0), 1 << steps)
        require(first_row == (radix, 0) and (first_row[0] * modulus) // radix == modulus,
                "inversion zero first row")
        # A zero first coefficient has nonnegative sign, and the other
        # coefficient is multiplied by zero regardless of its sign.
        for e_negative in (0, 1):
            first = first_row[0] * 0 + first_row[1] * 1
            correction = first_row[1] * e_negative
            multiplier = correction - ((inverse * first + correction) % radix)
            require(first + multiplier * modulus == 0,
                    "inversion zero coefficient")
        # Modular invariants f = d*a and g = e*a hold initially. The same
        # matrix acts on both pairs, and the correction adds multiples of
        # m before dividing by the invertible power-of-two radix.
        require(pow(radix, -1, modulus) * radix % modulus == 1,
                "inversion modular invariant cancellation")

    print(f"inversion {word_bits}-bit: {batches} x {steps} divsteps; "
          "transition, coefficient, normalization and word bounds checked")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository source root")
    args = parser.parse_args()
    moduli = check_source(args.root / "src")
    check_backend(32, 30, 30, moduli)
    check_backend(64, 62, 59, moduli)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
