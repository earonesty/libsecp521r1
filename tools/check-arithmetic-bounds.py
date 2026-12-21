#!/usr/bin/env python3
"""Check P-521 product polynomials and exact integer range obligations.

Generated column statements are parsed directly. The hand-written C routines
are modeled below, with exact source-file pins guarding the correspondence.
The checker uses only Python's arbitrary-precision integers.
"""

import argparse
from collections import Counter
from dataclasses import dataclass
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


def fit(value, bits, label):
    require(0 <= value < 1 << bits, f"{label}: {value} does not fit in {bits} bits")
    return value


# A polynomial is a map from sorted tuples of variable indices to coefficients.
# Explicit addition/subtraction preserves negative coefficients for checking
# the cross terms. Counter's arithmetic operators would discard them.
def add(*polys):
    result = Counter()
    for poly in polys:
        result.update(poly)
    return Counter({monomial: c for monomial, c in result.items() if c})


def scale(poly, multiplier):
    return Counter({monomial: c * multiplier for monomial, c in poly.items() if c * multiplier})


def mul(left, right):
    result = Counter()
    for a, ca in left.items():
        for b, cb in right.items():
            result[tuple(sorted(a + b))] += ca * cb
    return result


def upper(poly, maxima):
    result = 0
    for monomial, coefficient in poly.items():
        require(coefficient >= 0, "nonnegative polynomial required for upper bound")
        for variable in monomial:
            coefficient *= maxima[variable]
        result += coefficient
    return result


def bounded(poly, maxima, bits, label):
    fit(upper(poly, maxima), bits, label)
    return poly


# Generated statements may contain comments. Keep token separators and
# apply line splicing before replacing C comments.
QUOTED = r'"(?:\\.|[^"\\])*"' r"|'(?:\\.|[^'\\])*'"


def strip_comments(source):
    source = re.sub(r'\\\r?\n', '', source)
    return re.sub(r'(' + QUOTED + r')|/\*.*?\*/|//[^\n]*',
                  lambda match: match[1] if match[1] is not None else ' ',
                  source, flags=re.S)


@dataclass(frozen=True)
class Term:
    left: int
    right_array: str
    right: int
    shift: int


def read_columns(path, signatures):
    """Accept just the generator's straight-line C grammar, including casts."""
    source = path.read_text()
    # The generated grammar has no preprocessing directives. Reject C99
    # trigraphs even inside comments, since they translate before line
    # splicing and could change which statements the compiler sees.
    require(re.search(r"\?\?[=/'()!<>-]", source) is None,
            f"{path}: unsupported C trigraph in generated source")
    source = strip_comments(source)
    decimal = r'0|[1-9][0-9]*'
    functions = {}
    starts = list(re.finditer(r'((?:static inline|WIDE_INLINE) void (\w+)\([^{}]+\))\s*\{([^{}]*)\}', source))
    require(re.sub(r'\s+', '', re.sub(r'(?:static inline|WIDE_INLINE) void \w+\([^{}]+\)\s*\{[^{}]*\}', '', source)) == '',
            f"{path}: unsupported generated source")
    for match in starts:
        declaration, name, body = match.groups()
        require(name in signatures and name not in functions, f"{path}: unexpected function {name}")
        expected, length, word_bits, acc_bits = signatures[name]
        require(' '.join(declaration.split()) == expected, f"{name}: declaration changed")
        accumulator = 'uint64_t' if acc_bits == 64 else 'uint128'
        term_re = re.compile(
            rf'\({accumulator}\)(?:x\[({decimal})\]|\(x\[({decimal})\]\s*<<\s*({decimal})\))\s*\*\s*([xy])\[({decimal})\]')
        columns = []
        assignments = body.strip().rstrip(';').split(';')
        for index, statement in enumerate(assignments):
            assignment = re.fullmatch(rf'\s*out\[({decimal})\]\s*=\s*(.*?)\s*', statement, flags=re.S)
            require(assignment is not None and int(assignment[1]) == index, f"{name}: unexpected column assignment")
            terms = []
            if assignment[2] != '0':
                for expression in assignment[2].split('+'):
                    term = term_re.fullmatch(expression.strip())
                    require(term is not None, f"{name}: unsupported term {expression}")
                    terms.append(Term(int(term[1] or term[2]), term[4], int(term[5]), int(term[3] or 0)))
            columns.append(terms)
        require(len(columns) == length, f"{name}: unexpected column count")
        functions[name] = (columns, word_bits, acc_bits)
    require(set(functions) == set(signatures), f"{path}: missing functions")
    return functions


def generated(function, x, y, maxima):
    columns, word_bits, acc_bits = function
    result = []
    for terms in columns:
        polynomial = Counter()
        for term in terms:
            operands = x if term.right_array == 'x' else y
            require(term.left < len(x) and term.right < len(operands),
                    "generated column operand outside input")
            require(term.shift < word_bits, "generated shift count out of range")
            left = bounded(scale(x[term.left], 1 << term.shift), maxima, word_bits, "generated pre-cast shift")
            product = bounded(mul(left, operands[term.right]), maxima, acc_bits, "generated product")
            polynomial = bounded(add(polynomial, product), maxima, acc_bits, "generated column")
        result.append(polynomial)
    return result


def direct_columns(x, y, length, fold=False):
    """Independent ordered-pair convolution, including both cross terms of a square."""
    result = [Counter() for _ in range(length)]
    for i, a in enumerate(x):
        for j, b in enumerate(y):
            column = i + j
            weight = 1
            if fold and column >= length:
                column -= length
                weight = 2
            result[column] = add(result[column], scale(mul(a, b), weight))
    return result


def check_generated(function, x, y, maxima, fold=False):
    result = generated(function, x, y, maxima)
    require(result == direct_columns(x, y, len(result), fold), "generated convolution coefficient mismatch")
    return result


def split_product(x, y, maxima, split, half_low, half_high, acc_bits, word_bits):
    size = len(x)
    low = check_generated(half_low, x[:split], y[:split], maxima)
    high = check_generated(half_high, x[split:], y[split:], maxima)
    # In the unequal 4+5 split, the last digit is unpaired.
    x_sum = [bounded(add(x[i], x[i + split]), maxima, word_bits, "Karatsuba input sum") for i in range(split)]
    y_sum = [bounded(add(y[i], y[i + split]), maxima, word_bits, "Karatsuba input sum") for i in range(split)]
    x_sum.extend(x[2 * split:])
    y_sum.extend(y[2 * split:])
    sums = check_generated(half_high, x_sum, y_sum, maxima)
    cross = []
    for low_column, high_column, total in zip(low, high, sums):
        # The actual C subtraction order differs between the backends.
        if acc_bits == 64:
            middle = bounded(add(total, scale(low_column, -1)), maxima, acc_bits, "portable first subtraction")
            middle = add(middle, scale(high_column, -1))
        else:
            halves = bounded(add(low_column, high_column), maxima, acc_bits, "wide half-product sum")
            middle = add(total, scale(halves, -1))
        cross.append(bounded(middle, maxima, acc_bits, "Karatsuba cross-term subtraction"))

    # Model the handwritten combine expressions with their C intermediate
    # grouping. All coefficients are now nonnegative, so prefix bounds hold.
    result = []
    if acc_bits == 64:
        for i in range(split):
            pair = bounded(add(high[i], cross[i + split]), maxima, acc_bits, "portable upper plus middle")
            result.append(add(low[i], bounded(scale(pair, 2), maxima, acc_bits, "portable folded pair")))
        for i in range(split, size):
            pair = bounded(add(low[i], scale(high[i], 2)), maxima, acc_bits, "portable folded upper")
            result.append(add(pair, cross[i - split]))
    else:
        for i in range(4):
            pair = bounded(add(cross[i + 5], high[i + 1]), maxima, acc_bits, "wide folded pair")
            result.append(add(low[i], bounded(scale(pair, 2), maxima, acc_bits, "wide doubled pair")))
        for i in range(4, 8):
            pair = bounded(add(low[i], cross[i - 4]), maxima, acc_bits, "wide low plus cross")
            result.append(add(pair, scale(high[i + 1], 2)))
        result.append(add(cross[4], high[0]))
    for column in result:
        bounded(column, maxima, acc_bits, "assembled folded column")
    require(result == direct_columns(x, y, size, fold=True), "Karatsuba combination coefficient mismatch")
    return [upper(column, maxima) for column in result]


def inputs(left, right=None):
    x = [Counter({(i,): 1}) for i in range(len(left))]
    if right is None:
        return x, x, list(left)
    y = [Counter({(len(left) + i,): 1}) for i in range(len(right))]
    return x, y, list(left) + list(right)


def weights(base, length, chunks):
    """Check digit routing by polynomial coefficients in independent chunks.

    chunks is a list of (source exponent, destination exponent, multiplier).
    """
    require(base ** length == 2 * (P + 1), "unexpected field radix")
    for source, dest, multiplier in chunks:
        require((pow(base, source, P) - multiplier * pow(base, dest, P)) % P == 0,
                "carry/reduction digit routing mismatch")


def portable_unpack(columns):
    base = 1 << 29
    mask = base - 1
    carry = 0
    for bound in columns[:-1]:
        carry = fit(carry + bound, 64, "portable incoming carry") >> 29
    carry = fit(carry + columns[-1], 64, "portable top carry") >> 28
    # First pass represents columns mod p by 521 low bits plus high carry.
    require(base ** 17 * (base // 2) == P + 1, "portable top carry weight")
    folded = P + carry
    require(folded <= 2 * P, "portable fold exceeds fe_reduce precondition")
    for _ in columns[:-1]:
        carry = fit(carry + mask, 64, "portable second carry") >> 29
    fit(base // 2 - 1 + carry, 29, "portable top digit after carry")
    # The output word reads up to three adjacent digits. All selected bits
    # fit within the 64-bit temporary. Higher truncated bits are unused.
    for word in range(17):
        bit = word * 32
        index, offset = divmod(bit, 29)
        require(index + 2 < 20 and offset + 32 <= 64, "portable unpack word bounds")
        for position in range(32):
            require((index + (offset + position) // 29) * 29 + (offset + position) % 29 == bit + position,
                    "portable unpack bit mapping")
    # Any u in [0,2p] folds to a value <= p. If bit 521 is clear the
    # remaining low bits are <= p. If set, u-2^521+1 <= p.
    require(2 * P - (1 << 521) + 1 == P, "portable final Mersenne fold")
    fit(folded, 522, "portable final reduction input")


def wide_reduce(columns):
    base = 1 << 58
    mask = base - 1
    # Decompose each column into low, middle and high radix digits.
    low = [min(c, mask) for c in columns]
    middle = [min(c >> 58, mask) for c in columns]
    high = [fit(c >> 116, 64, "wide high digit") for c in columns]
    for c in columns:
        fit(c, 128, "wide reduction input")
    output = [low[0] + 2 * (middle[8] + high[7]), low[1] + middle[0] + 2 * high[8]]
    output.extend(low[i] + middle[i - 1] + high[i - 2] for i in range(2, 9))
    for bound in output:
        fit(bound, 60, "wide reduced limb")
    # Independently check each of the 27 source chunk weights against the
    # reduction's destination. B^9 = 2 mod p accounts for the wraps.
    routing = [(i, i, 1) for i in range(9)]
    routing += [(i + 1, i + 1, 1) for i in range(8)] + [(9, 0, 2)]
    routing += [(i + 2, i + 2, 1) for i in range(7)] + [(9, 0, 2), (10, 1, 2)]
    weights(base, 9, routing)


def weighted(digits, base):
    return sum(value * base ** i for i, value in enumerate(digits))


def check_portable(functions):
    base = 1 << 29
    require(base ** 18 == 2 * (P + 1), "portable radix fold")
    bounds = [base - 1] * 17 + [base // 2 - 1]
    for square in (False, True):
        x, y, maxima = inputs(bounds, None if square else bounds)
        half = functions["portable_square_columns" if square else "portable_mul_columns"]
        columns = split_product(x, y, maxima, 9, half, half, 64, 32)
        portable_unpack(columns)
        print(f"portable {'square' if square else 'multiply'}: {max(columns).bit_length()}-bit maximum folded column")


def check_wide(functions):
    base = 1 << 58
    maximum = 4 * base - 1
    bounds = [maximum] * 9
    prime_digits = [base - 1] * 8 + [base // 2 - 1]
    loose_bias = [5 * (base - 2)] + [5 * (base - 1)] * 8
    require(weighted(prime_digits, base) == P, "wide prime digits")
    require(weighted(loose_bias, base) == 10 * P, "wide loose subtraction bias")

    def product(left, right):
        x, y, maxima = inputs(left, right)
        return split_product(x, y, maxima, 4, functions["wide_mul4_columns"],
                             functions["wide_mul5_columns"], 128, 64)

    def square(operand):
        x, y, maxima = inputs(operand)
        cols = check_generated(functions["wide_square_columns"], x, y, maxima, fold=True)
        return [upper(poly, maxima) for poly in cols]

    def finish(label, columns):
        wide_reduce(columns)
        print(f"wide {label}: {max(columns).bit_length()}-bit maximum folded column")

    finish("multiply", product(bounds, bounds))
    square_cols = square(bounds)
    finish("square", square_cols)

    # 3(a+b)(a-b) with a 10p bias in the difference.
    sums = [fit(6 * maximum, 64, "wide triple sum")] * 9
    differences = [fit(bias + maximum, 64, "wide loose difference") for bias in loose_bias]
    require(min(loose_bias) >= maximum, "wide loose subtraction underflow")
    finish("triple-sum-difference", product(differences, sums))

    scaled_bias = [128 * digit for digit in prime_digits]
    for shift in (1, 2, 3):
        scaled = fit(maximum << shift, 64, "wide shifted field limb")
        require(min(scaled_bias) >= scaled, "wide square-minus-scaled bias underflow")
        finish(f"square-minus-scaled ({shift})", [c + b for c, b in zip(square_cols, scaled_bias)])
    doubled = fit(2 * maximum, 64, "wide square sum")
    require(min(scaled_bias) >= doubled, "wide square-sum-minus-sum bias underflow")
    finish("square-sum-minus-sum", [c + b for c, b in zip(square([doubled] * 9), scaled_bias)])

    # alpha*(4*beta-x)-8*gamma^2. The difference and square are
    # independently bounded because beta, x, alpha and gamma may differ.
    four_beta = fit(maximum << 2, 64, "wide beta shift")
    difference = [fit(four_beta + b, 64, "wide Jacobian difference") for b in loose_bias]
    product_cols = product(bounds, difference)
    unit = 9 << 66
    bias = [unit * (base - 2)] + [unit * (base - 1)] * 8
    require(weighted(bias, base) == 2 * unit * P, "wide Jacobian subtraction bias")
    for c, b in zip(square_cols, bias):
        require(fit(c << 3, 128, "wide scaled square") <= b, "wide Jacobian square underflow")
    finish("Jacobian doubling y", [c + b for c, b in zip(product_cols, bias)])

    # Partial carry on add, subtract, and scale. A whole-limb carry from
    # the top wraps to digit zero with weight two.
    weights(base, 9, [(i + 1, i + 1, 1) for i in range(8)] + [(9, 0, 2)])
    require(weighted([16 * digit for digit in prime_digits], base) == 16 * P,
            "wide subtraction bias")
    require(16 * min(prime_digits) >= maximum, "wide subtraction underflow")
    for label, maxima in (
        ("add", [2 * maximum] * 9),
        ("subtract", [maximum + 16 * digit for digit in prime_digits]),
        ("scale", [maximum << 3] * 9),
    ):
        for m in maxima:
            fit(m, 64, "wide " + label)
        fit(base - 1 + 2 * (maxima[-1] >> 58), 60, "wide partial carry digit 0")
        for m in maxima[:-1]:
            fit(base - 1 + (m >> 58), 60, "wide partial carry")
    # Contract's first carry is small; a second carry can only be 0 or 1.
    carry = 0
    for m in bounds[:-1]:
        carry = fit(carry + m, 64, "wide normalization carry") >> 58
    carry = fit(carry + bounds[-1], 64, "wide normalization top") >> 57
    require(carry <= 8, "wide first normalization carry")
    first_carry = carry
    # fe_is_zero solves X = k*p via the bottom digit -k mod B and checks
    # X+k = k*2^521. The actual k is below B, so this candidate is unique.
    raw_max = weighted(bounds, base)
    require(raw_max // P < base, "wide zero-test multiplier bound")
    require(P % base == base - 1, "wide zero-test low digit")
    carry = base - 1
    for m in bounds[:-1]:
        carry = fit(carry + m, 64, "wide zero-test carry") >> 58
    fit(carry + bounds[-1], 64, "wide zero-test top carry")
    fit(base - 1 + first_carry, 64, "wide normalization fold")
    folded = P + first_carry
    require(folded < 2 * (P + 1), "wide second normalization range")
    # If the second carry is one, the low part is at most carry-1.
    require(folded - (P + 1) + 1 <= P, "wide second fold bound")


def read_scalar_constant(source, name):
    match = re.search(r'\b' + name + r'\s*=\s*\{\{([^}]+)\}\}', source)
    require(match is not None, f"missing scalar constant {name}")
    words = [token.strip() for token in match[1].split(',')]
    require(len(words) == 17 and all(re.fullmatch(r'0x[0-9a-fA-F]+u', word) for word in words),
            f"unexpected scalar constant {name}")
    return weighted([fit(int(word[:-1], 16), 32, name) for word in words], 1 << 32)


def check_scalar(source, wide):
    radix = 1 << 544
    require(read_scalar_constant(source, "order") == N, "P-521 group order mismatch")
    require(read_scalar_constant(source, "r_squared") == radix ** 2 % N, "Montgomery R-squared mismatch")
    require(read_scalar_constant(source, "high_threshold") == (N + 1) // 2, "half-order mismatch")
    factors = [
        int(re.search(r'montgomery_factor\s*=\s*(0x[\da-f]+)u', source)[1], 16),
        int(re.search(r'const uint64_t inverse\s*=\s*UINT64_C\((0x[\da-f]+)\)', wide)[1], 16),
    ]
    for word_bits, words, schedule, factor in (
        (32, 17, [32] * 17, factors[0]), (64, 9, [64] * 8 + [32], factors[1]),
    ):
        base = 1 << word_bits
        mask = base - 1
        require((N * factor + 1) % base == 0, "Montgomery inverse constant mismatch")
        # Every multiply/add row uses one full product, stored digit and
        # previous carry. A correction tail adds the previous row's overflow
        # flag (<=1), not a whole carry word.
        require(fit(mask * mask + mask + mask, 2 * word_bits, "Montgomery inner accumulator") == base ** 2 - 1,
                "unexpected word-product bound")
        require((mask + 1) >> word_bits == 1, "Montgomery tail carry range")
        offset = 0
        correction_max = 0
        for width in schedule:
            step = 1 << width
            require((N * (factor % step) + 1) % step == 0, "Montgomery low-bit cancellation")
            correction_max += (step - 1) << offset
            offset += width
        require(offset == 544 and correction_max == radix - 1, "Montgomery correction radix")
        # a < R, b < n and correction multiplier < R.
        total = (radix - 1) * (N - 1) + correction_max * N
        require(total < 2 * radix * N and total < base ** (2 * words), "Montgomery product/correction carry")
        require(total // radix < 2 * N < radix, "Montgomery final single subtraction")
        # The quotient is extracted starting at bit 544 in either layout.
        for i in range(17):
            if word_bits == 64:
                word, shift = words - 1 + (i + 1) // 2, ((i + 1) % 2) * 32
            else:
                word, shift = words + i, 0
            require(word * word_bits + shift == 544 + 32 * i, "Montgomery quotient bit extraction")
            require(word < 2 * words and shift + 32 <= word_bits, "Montgomery quotient bounds")
        print(f"scalar {word_bits}-bit: inverse, row bounds, 544-bit cancellation and quotient bound checked")


def equivalent(left, right, label):
    require(all(coefficient % P == 0 for coefficient in add(left, scale(right, -1)).values()),
            label + ": modular polynomial mismatch")


def check_fused_identities():
    # Independent symbolic field values, each representing a complete radix
    # expansion. The C biases are exact multiples of p, checked with their
    # digit weights in check_wide. The desired expressions have no biases.
    a, b, c, d = [Counter({(i,): 1}) for i in range(4)]
    bias10 = Counter({(): 10 * P})
    bias128 = Counter({(): 128 * P})
    equivalent(mul(add(a, scale(b, -1), bias10), scale(add(a, b), 3)),
               scale(add(mul(a, a), scale(mul(b, b), -1)), 3), "triple-sum-difference")
    for shift in (1, 2, 3):
        equivalent(add(mul(a, a), bias128, scale(b, -(1 << shift))),
                   add(mul(a, a), scale(b, -(1 << shift))), "square-minus-scaled")
    summed = add(a, b)
    equivalent(add(mul(summed, summed), bias128, scale(c, -1), scale(d, -1)),
               add(mul(summed, summed), scale(c, -1), scale(d, -1)), "square-sum-minus-sum")
    square_bias = Counter({(): (9 << 67) * P})
    equivalent(add(mul(a, add(scale(b, 4), scale(c, -1), bias10)),
                   square_bias, scale(mul(d, d), -8)),
               add(scale(mul(a, b), 4), scale(mul(a, c), -1), scale(mul(d, d), -8)),
               "Jacobian doubling y")


def check_field_boundaries():
    # The portable add, subtract and scale routines preserve canonical
    # representatives. A single wrapped limb subtraction has range
    # [-2^32,2^32-1], so bit 63 of its uint64_t result detects borrowing.
    limb_radix = 1 << 32
    radix = 1 << 544
    require(2 * P < radix, "portable addition radix")
    fit(2 * (limb_radix - 1) + 1, 64, "portable add carry")
    require(limb_radix - 1 < 1 << 63 <= (1 << 64) - limb_radix,
            "portable subtraction borrow bit")
    minimum, maximum = radix - (P - 1) + P, radix - 1 + P
    require(radix <= minimum <= maximum < radix + P, "portable negative subtraction correction")
    for shift in (1, 2, 3):
        # Every old bit is multiplied by 2^shift modulo p. Rotating the
        # 521 bits permutes them, so a canonical non-all-ones input stays
        # non-all-ones.
        destinations = [(bit + shift) % 521 for bit in range(521)]
        require(len(set(destinations)) == 521, "portable rotation bijection")
        for bit, destination in enumerate(destinations):
            require(pow(2, bit + shift, P) == pow(2, destination, P),
                    "portable rotation weight")

    # Portable packing cuts a 521-bit canonical representative into 29-bit
    # digits using two adjacent 32-bit words. Verify every selected bit and
    # that all reads stay within the 17-word source.
    for digit in range(18):
        index, offset = divmod(digit * 29, 32)
        require(index + 1 < 17 and offset + 29 <= 64, "portable pack word bounds")
        for bit in range(29):
            source = index * 32 + offset + bit
            require(source == digit * 29 + bit, "portable pack bit mapping")

    # Wide import/export uses nine packed 64-bit words, with a six-bit
    # offset increase per radix-58 digit. The unused input bits are zero
    # by the canonical 521-bit boundary assumption.
    for digit in range(9):
        shift = 6 * digit
        for bit in range(58):
            if bit < shift:
                source = (digit - 1) * 64 + (64 - shift) + bit
            else:
                source = digit * 64 + bit - shift
            require(source == digit * 58 + bit, "wide import bit mapping")
    for word in range(9):
        shift = 6 * word
        for bit in range(64 if word < 8 else 9):
            if bit < 58 - shift:
                source = word * 58 + shift + bit
            else:
                source = (word + 1) * 58 + bit - (58 - shift)
            require(source == word * 64 + bit, "wide export bit mapping")

    # The native conversion joins and splits the canonical 32-bit words
    # in pairs; the final native word contains just the ninth top bit.
    for bit in range(521):
        word, offset = divmod(bit, 32)
        require((word // 2) * 64 + 32 * (word % 2) + offset == bit,
                "native pack/unpack bit mapping")
    for zero in (0, 1):
        keep = ((1 << 32) + 1) * ((1 << 32) - 1 if not zero else 0)
        expected = 0 if zero else (1 << 64) - 1
        require(keep == expected, "native inverse mask")
        require((1 & ~keep) == zero, "native zero-to-one substitution")


def power(poly, exponent):
    result = Counter({(): 1})
    for _ in range(exponent):
        result = mul(result, poly)
    return result


def polynomial_equal(left, right, label):
    require(not add(left, scale(right, -1)), label + ": polynomial mismatch")


def check_group_models():
    # Independent affine variables and nonzero projective scales. The
    # identities below are exact over the polynomial ring, before taking
    # residues modulo p. Field operation correctness and the P-521 group
    # order are hypotheses of this model.
    x, y, z, x2, y2, z2, curve_b, scale_factor = [
        Counter({(i,): 1}) for i in range(8)
    ]

    def homogeneous_curve(xh, yh, zh):
        return add(mul(power(yh, 2), zh), scale(power(xh, 3), -1),
                   scale(mul(xh, power(zh, 2)), 3), scale(mul(curve_b, power(zh, 3)), -1))

    def jacobian_curve(xj, yj, zj):
        return add(power(yj, 2), scale(power(xj, 3), -1),
                   scale(mul(xj, power(zj, 4)), 3), scale(mul(curve_b, power(zj, 6)), -1))

    # Homogeneous -> Jacobian (X*Z,Y*Z^2,Z) and back (X*Z,Y,Z^3).
    # Cross multiplication verifies the affine coordinate equality
    # whenever Z is nonzero. The curve equations differ by powers of Z.
    xj, yj = mul(x, z), mul(y, power(z, 2))
    polynomial_equal(mul(xj, z), mul(x, power(z, 2)), "homogeneous-to-Jacobian x")
    polynomial_equal(mul(yj, z), mul(y, power(z, 3)), "homogeneous-to-Jacobian y")
    polynomial_equal(jacobian_curve(xj, yj, z), mul(homogeneous_curve(x, y, z), power(z, 3)),
                     "homogeneous-to-Jacobian curve")
    xh, yh, zh = mul(x, z), y, power(z, 3)
    polynomial_equal(mul(xh, power(z, 2)), mul(x, zh), "Jacobian-to-homogeneous x")
    polynomial_equal(mul(yh, power(z, 3)), mul(y, zh), "Jacobian-to-homogeneous y")
    polynomial_equal(homogeneous_curve(xh, yh, zh), mul(jacobian_curve(x, y, z), power(z, 3)),
                     "Jacobian-to-homogeneous curve")
    polynomial_equal(homogeneous_curve(mul(x, scale_factor), mul(y, scale_factor), mul(z, scale_factor)),
                     mul(homogeneous_curve(x, y, z), power(scale_factor, 3)), "homogeneous rescaling")
    zero, one = Counter(), Counter({(): 1})
    polynomial_equal(homogeneous_curve(zero, one, zero), zero, "homogeneous infinity")
    polynomial_equal(jacobian_curve(one, one, zero), zero, "Jacobian infinity")
    # The infinity substitutions use these two representations, and
    # five doublings of a finite order-n substitute remain finite
    # because each coefficient 2^i is below n.
    require(all(1 << i < N for i in range(1, 6)), "native doubling substitute order")

    # dbl-2001-b compared with the affine tangent formula. Affine
    # coordinates x,y are kept symbolic and (X,Y,Z)=(xZ²,yZ³,Z).
    xj, yj = mul(x, power(z, 2)), mul(y, power(z, 3))
    delta, gamma = power(z, 2), power(yj, 2)
    beta = mul(xj, gamma)
    alpha = scale(mul(add(xj, delta), add(xj, scale(delta, -1))), 3)
    zd = add(power(add(yj, z), 2), scale(gamma, -1), scale(delta, -1))
    xd = add(power(alpha, 2), scale(beta, -8))
    yd = add(mul(alpha, add(scale(beta, 4), scale(xd, -1))), scale(power(gamma, 2), -8))
    tangent_num = scale(add(power(x, 2), Counter({(): -1})), 3)
    tangent_den = scale(y, 2)
    xd_num = add(power(tangent_num, 2), scale(mul(x, power(tangent_den, 2)), -2))
    yd_num = add(mul(tangent_num, add(mul(x, power(tangent_den, 2)), scale(xd_num, -1))),
                 scale(mul(y, power(tangent_den, 3)), -1))
    polynomial_equal(zd, mul(tangent_den, power(z, 4)), "Jacobian doubling denominator")
    polynomial_equal(xd, mul(xd_num, power(z, 8)), "Jacobian doubling x")
    polynomial_equal(yd, mul(yd_num, power(z, 12)), "Jacobian doubling y")

    # add-1998-cmo-2 compared with the independent affine secant
    # formula, including the effective affine path that divides the
    # accumulator denominator by the table's shared denominator.
    secant_num, secant_den = add(y2, scale(y, -1)), add(x2, scale(x, -1))
    xa_num = add(power(secant_num, 2), scale(mul(add(x, x2), power(secant_den, 2)), -1))
    ya_num = add(mul(secant_num, add(mul(x, power(secant_den, 2)), scale(xa_num, -1))),
                 scale(mul(y, power(secant_den, 3)), -1))
    for affine in (False, True):
        if affine:
            # In this path write Z1 = z*C and az=Z1/C=z. The
            # nonzero C and its inverse justify that substitution.
            denominator = mul(z, z2)
            az = z
            xj, yj = mul(x, power(denominator, 2)), mul(y, power(denominator, 3))
            u1, s1 = xj, yj
            multiplier = denominator
        else:
            denominator, az = z, z
            xj, yj = mul(x, power(z, 2)), mul(y, power(z, 3))
            u1, s1 = mul(xj, power(z2, 2)), mul(yj, power(z2, 3))
            multiplier = mul(z, z2)
        xj2, yj2 = mul(x2, power(z2, 2)), mul(y2, power(z2, 3))
        h = add(mul(xj2, power(az, 2)), scale(u1, -1))
        r = add(mul(yj2, power(az, 3)), scale(s1, -1))
        hh, hhh = power(h, 2), power(h, 3)
        v = mul(u1, hh)
        xa = add(power(r, 2), scale(v, -2), scale(hhh, -1))
        ya = add(mul(r, add(v, scale(xa, -1))), scale(mul(s1, hhh), -1))
        ratio = h if affine else mul(h, z2)
        za = mul(denominator, ratio)
        label = "shared-denominator mixed addition" if affine else "general Jacobian addition"
        polynomial_equal(za, mul(secant_den, power(multiplier, 3)), label + " denominator")
        polynomial_equal(xa, mul(xa_num, power(multiplier, 6)), label + " x")
        polynomial_equal(ya, mul(ya_num, power(multiplier, 9)), label + " y")

    # The public Co-Z walk uses a common denominator z for both inputs,
    # then updates the sum and the retained step to the denominator z*h.
    left_x, left_y = mul(x, power(z, 2)), mul(y, power(z, 3))
    step_x, step_y = mul(x2, power(z, 2)), mul(y2, power(z, 3))
    h, r = add(step_x, scale(left_x, -1)), add(step_y, scale(left_y, -1))
    left_scaled = mul(left_x, power(h, 2))
    step_scaled = mul(step_x, power(h, 2))
    hhh = add(step_scaled, scale(left_scaled, -1))
    coz_z = mul(z, h)
    coz_x = add(power(r, 2), scale(left_scaled, -1), scale(step_scaled, -1))
    coz_y = add(mul(r, add(left_scaled, scale(coz_x, -1))), scale(mul(left_y, hhh), -1))
    polynomial_equal(coz_z, mul(secant_den, power(z, 3)), "public Co-Z denominator")
    polynomial_equal(coz_x, mul(xa_num, power(z, 6)), "public Co-Z x")
    polynomial_equal(coz_y, mul(ya_num, power(z, 9)), "public Co-Z y")
    polynomial_equal(step_scaled, mul(x2, power(coz_z, 2)), "public Co-Z retained step x")
    polynomial_equal(mul(step_y, hhh), mul(y2, power(coz_z, 3)), "public Co-Z retained step y")

    # For a finite order-n base, the step 2P and odd-multiple walk
    # P,3P,...,31P never hit infinity or an equal/opposite pair.
    # Their cached doubles also stay finite. Since n is odd, no finite
    # order-n point can have y=0. The secant denominator is nonzero
    # for unequal/nonopposite points on the curve.
    require(N & 1 and N > 62, "odd-multiple order bound")
    coefficients = list(range(1, 32, 2))
    for coefficient in coefficients:
        require(coefficient % N and (2 * coefficient) % N, "odd-multiple finite double")
    for previous in coefficients[:-1]:
        require((previous - 2) % N and (previous + 2) % N, "odd-multiple nonexceptional addition")

    # Each walk denominator is Z_i = Z_0 * R_1 * ... * R_i.
    # The actual backward running product F_i of remaining ratios
    # must satisfy Z_i*F_i=C at the final common denominator.
    ratios = [Counter({(8 + i,): 1}) for i in range(15)]
    denominators = [z]
    for ratio in ratios:
        denominators.append(mul(denominators[-1], ratio))
    common = denominators[-1]
    factor = Counter({(): 1})
    for i in reversed(range(16)):
        polynomial_equal(mul(denominators[i], factor), common, "odd-table common denominator")
        xentry = mul(x, power(denominators[i], 2))
        yentry = mul(y, power(denominators[i], 3))
        polynomial_equal(mul(xentry, power(factor, 2)), mul(x, power(common, 2)), "odd-table rescale x")
        polynomial_equal(mul(yentry, power(factor, 3)), mul(y, power(common, 3)), "odd-table rescale y")
        if i:
            factor = mul(factor, ratios[i - 1])
    # For the eight public entries the reverse product instead recovers
    # 1/Z_i as F_i/C. The coordinate scaling checks above also justify
    # affine recovery by division by the corresponding powers of C.
    require(all((coefficient - 2) % N and (coefficient + 2) % N
                for coefficient in range(1, 14, 2)), "public Co-Z nonexceptional addition")
    # The full 521-bit complement in native_select computes p-Y,
    # which remains canonical for every 1 <= Y <= p-1.
    native_mask = weighted([(1 << 64) - 1] * 8 + [0x1ff], 1 << 64)
    require(native_mask == P and P - (P - 1) == 1 and P - 1 < P, "native sign mask")
    print("group: coordinate, Jacobian formula and odd-table rescale polynomial identities checked")


def check_blinded_encoding():
    # The scalar is canonical after the modeled Montgomery conversion.
    # Blinding multiplies n by an arbitrary 128-bit integer and adds it
    # to a canonical a. The byte-aligned output has one used high bit.
    base = 1 << 32
    input_words, blind_words = 17, 4
    blind_max = base ** blind_words - 1
    maximum = N - 1 + blind_max * N
    require(maximum < 1 << 649, "blinded scalar encoding bound")
    require(N - 1 < 1 << 521, "unblinded scalar encoding bound")
    # Expand the schoolbook rows in independent raw and blind digits.
    # Their weighted sum must equal A + b*n, with n's actual 32-bit
    # digits. Each carry step preserves this sum by replacing a value
    # with its low radix digit and its upper carry.
    raw = [Counter({(i,): 1}) for i in range(input_words)]
    blind = [Counter({(input_words + i,): 1}) for i in range(blind_words)]
    raw_value = add(*(scale(digit, base ** i) for i, digit in enumerate(raw)))
    blind_value = add(*(scale(digit, base ** i) for i, digit in enumerate(blind)))
    rows = raw_value
    for i, digit in enumerate(blind):
        for j in range(input_words):
            modulus_digit = (N >> (32 * j)) & (base - 1)
            rows = add(rows, scale(digit, modulus_digit * base ** (i + j)))
    polynomial_equal(rows, add(raw_value, scale(blind_value, N)), "blinded scalar row weights")

    for i in range(blind_words):
        # The input multiplier is big endian. Each row loads the
        # corresponding four-byte word in most-significant-first order.
        for byte in range(4):
            position = 16 - 4 * (i + 1) + byte
            require(0 <= position < 16 and 32 * i + 8 * (3 - byte) == 8 * (15 - position),
                    "blinded multiplier byte mapping")
        # Each row's highest written limb is new. Every inner index
        # refers to a previously initialized word.
        initialized = input_words + i
        for j in range(input_words):
            require(i + j < initialized, "blinded row initialized operand")
            fit((base - 1) ** 2 + 2 * (base - 1), 64, "blinded row accumulator")
        require(i + input_words == initialized < input_words + blind_words, "blinded carry word")
    for length, word_count, bits, value_max in ((66, 17, 521, N - 1), (82, 21, 649, maximum)):
        require(bits == 8 * length - 7 <= 32 * word_count, "scalar encoding size")
        # The byte loop extracts each successive least-significant byte
        # into the reverse position of the big-endian encoding.
        for byte in range(length):
            word, shift = byte // 4, 8 * (byte % 4)
            require(word < word_count and shift + 8 <= 32, "scalar encoding word read")
            require(32 * word + shift == 8 * byte, "scalar byte coefficient")
        require(value_max < 1 << (8 * length), "scalar byte capacity")
    print("scalar blinding: 649-bit bound, row initialization and byte mapping checked")


# Pin complete handwritten inputs to the reviewed models. Exact bytes
# include comments, preprocessing conditions, macro definitions and
# type declarations. A source edit requires reviewing model
# correspondence and explicitly refreshing the relevant pin.
SOURCE_PINS = {
    "group.c": "f2ac579eb54c26e16e87890c0f624e43827c525956cd383765d596c17336b668",
    "group.h": "2a89a61efa3b5300a56fa605a0e8a1ba3246fda662eb0b7ef01f4764729b8699",
    "group_p521.inc": "1b4e22fd0388abdae078d98da3ef2274f8c4ee050af9578523f591b11515cc1c",
    "x86_64/group_native.inc": "1dcfb8e9ec758bd367245150c51f662fd3bb14159d99608348243ec51f1b1243",
    "clear.h": "c603b548a327d6c4073a625dc47237167350b141f39fa9f27694eab0761dc91a",
    "field.c": "960863cbe579bdf6513ef4903dcb428bdaee65ffde01fa68a670d6498a021970",
    "field.h": "95510770f5d05c52978cc2940a7dd2a6542def30f6ec60783d7b69e1f52592fd",
    "field_portable.c": "71f13b67c548df2d489a010405db1faeec4bd13819eda894d83684f3a18d330b",
    "field_wide.c": "360da6af08feb50c73532477a3f067168fa75ba468935d8805b094cef5429a47",
    "limbs.h": "10999c2af7be8ffb156255934d35bb78857c623980e83fbb2e63ea8695c7ca88",
    "scalar.c": "bd42ff48f6d65e6fa64a6e2cb2af90aaa12ac2df7dea25daa40a1b5269f2edf8",
    "scalar.h": "22df203a73520db2e46f8eee2d19324d7fadb8a3fa446f8080ad55516e1f16dc",
    "scalar_wide.inc": "bc7d14c36e02e3764ed9a75231792bc06848f64704050ec92001bcf01757308a",
    "x86_64/field_words.h": "827df9297deabf064985f317284bd9475c9a95e1279d496a0ddc67c6e78ebf56",
}


def check_source_pins(source):
    for filename, expected in SOURCE_PINS.items():
        actual = hashlib.sha256((source / filename).read_bytes()).hexdigest()
        require(actual == expected, f"{filename}: model source pin changed; review model correspondence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository source root")
    args = parser.parse_args()
    source = args.root / "src"
    portable = read_columns(source / "field_portable_columns.inc", {
        "portable_mul_columns": (
            "static inline void portable_mul_columns(uint64_t out[PACKED_LIMBS], const uint32_t x[PACKED_HALF_LIMBS], const uint32_t y[PACKED_HALF_LIMBS])", 18, 32, 64),
        "portable_square_columns": (
            "static inline void portable_square_columns(uint64_t out[PACKED_LIMBS], const uint32_t x[PACKED_HALF_LIMBS])", 18, 32, 64),
    })
    wide = read_columns(source / "field_wide_columns.inc", {
        "wide_mul4_columns": (
            "WIDE_INLINE void wide_mul4_columns(uint128 out[WIDE_LIMBS], const uint64_t x[4], const uint64_t y[4])", 9, 64, 128),
        "wide_mul5_columns": (
            "WIDE_INLINE void wide_mul5_columns(uint128 out[WIDE_LIMBS], const uint64_t x[5], const uint64_t y[5])", 9, 64, 128),
        "wide_square_columns": (
            "WIDE_INLINE void wide_square_columns(uint128 out[WIDE_LIMBS], const uint64_t x[WIDE_LIMBS])", 9, 64, 128),
    })
    check_source_pins(source)
    check_field_boundaries()
    check_fused_identities()
    check_group_models()
    check_blinded_encoding()
    check_portable(portable)
    check_wide(wide)
    check_scalar((source / "scalar.c").read_text(), (source / "scalar_wide.inc").read_text())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
