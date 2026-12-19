#!/usr/bin/env python3
"""Check P-521 product polynomials and exact integer range obligations.

Generated column statements are parsed directly. The hand-written C routines
are modeled below, with normalized-source pins guarding the correspondence.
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


# Preserve quoted tokens and replace comments with whitespace, following
# C's line splicing and comment replacement translation phases.
QUOTED = r'"(?:\\.|[^"\\])*"' r"|'(?:\\.|[^'\\])*'"
C_TOKEN = re.compile(QUOTED + r'|[A-Za-z_]\w*|0[xX][\da-fA-F]+[uUlL]*|\d+[uUlL]*|'
                     r'<<=|>>=|\+\+|--|<<|>>|->|&&|\|\||[+*/%&|^!=-]=|<=|>=|[^\s]')


def strip_comments(source):
    source = re.sub(r'\\\r?\n', '', source)
    return re.sub(r'(' + QUOTED + r')|/\*.*?\*/|//[^\n]*',
                  lambda match: match[1] if match[1] is not None else ' ',
                  source, flags=re.S)


def c_tokens(source):
    return C_TOKEN.findall(source)


def declaration_tokens(source):
    # Keep logical directive lines separate. In C, vertical tab and form
    # feed are whitespace inside a line, not newline characters. Blank
    # directives in the token stream while preserving source offsets.
    lines = source.split('\n')
    directives = []
    code = []
    for line in lines:
        if line.lstrip(' \t\v\f\r').startswith('#'):
            directives.append(c_tokens(line))
            code.append(' ' * len(line))
        else:
            code.append(line)

    matches = list(C_TOKEN.finditer('\n'.join(code)))
    starts = []
    depth = 0
    for i, match in enumerate(matches):
        token = match[0]
        if depth == 0 and (i == 0 or matches[i - 1][0] in (';', '}')):
            starts.append(i)
        if token == '{':
            depth += 1
        elif token == '}':
            depth -= 1
            require(depth >= 0, "unbalanced declaration braces")
    require(depth == 0, "unbalanced declaration braces")
    return matches, starts, directives


@dataclass(frozen=True)
class Term:
    left: int
    right_array: str
    right: int
    shift: int


def read_columns(path, signatures):
    """Accept just the generator's straight-line C grammar, including casts."""
    source = strip_comments(path.read_text())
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
            rf'\({accumulator}\)(?:x\[(\d+)\]|\(x\[(\d+)\]\s*<<\s*(\d+)\))\s*\*\s*([xy])\[(\d+)\]')
        columns = []
        assignments = body.strip().rstrip(';').split(';')
        for index, statement in enumerate(assignments):
            assignment = re.fullmatch(r'\s*out\[(\d+)\]\s*=\s*(.*?)\s*', statement, flags=re.S)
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


def check_constants(sources):
    # Compare complete declarations, including types, right-hand sides,
    # and terminating delimiters. Macro definitions end at the logical
    # line boundary after backslash-newline splicing.
    definitions = {
        "limbs.h": [
            "enum { LIMB_BITS = 32, LIMB_COUNT = 17, LIMB_BYTES = 66 };",
        ],
        "field.h": [
            "enum { FE_LIMBS = LIMB_COUNT, FE_BYTES = LIMB_BYTES };",
            "enum { FE_WIDE_LIMBS = 9 };",
            "#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)",
            "typedef struct { uint64_t limb[FE_WIDE_LIMBS]; } fe;",
            "typedef struct { uint32_t limb[FE_LIMBS]; } fe;",
        ],
        "field.c": [
            "enum { TOP_BITS = 9, TOP_MASK = (1 << TOP_BITS) - 1 };",
        ],
        "field_portable.c": [
            "enum { TOP_BITS = 9, TOP_MASK = (1 << TOP_BITS) - 1 };",
            "enum { PACKED_HALF_LIMBS = 9, PACKED_LIMBS = 2 * PACKED_HALF_LIMBS, PACKED_BITS = 29 };",
            "static const uint32_t packed_mask = (UINT32_C(1) << PACKED_BITS) - 1;",
        ],
        "field_wide.c": [
            "__extension__ typedef unsigned __int128 uint128;",
            "enum { WIDE_LIMBS = FE_WIDE_LIMBS, WIDE_BITS = 58, WIDE_TOP_BITS = 57, PACK_SHIFT = 64 - WIDE_BITS };",
            "static const uint64_t mask_limb = FE_WIDE_MASK;",
            "static const uint64_t mask_top = (UINT64_C(1) << WIDE_TOP_BITS) - 1;",
        ],
        "scalar.h": [
            "typedef struct { uint32_t limb[LIMB_COUNT]; } scalar;",
        ],
        "scalar_wide.inc": [
            "__extension__ typedef unsigned __int128 scalar_uint128;",
            "enum { SCALAR_WIDE_WORDS = (LIMB_COUNT + 1) / 2, SCALAR_WIDE_BITS = 2 * LIMB_BITS };",
        ],
        "x86_64/field_words.h": [
            "enum { NATIVE_FE_WORDS = 9 };",
        ],
    }
    for filename, declarations in definitions.items():
        source = strip_comments(sources[filename])
        matches, starts, directives = declaration_tokens(source)
        tokens = [match[0] for match in matches]
        for declaration in declarations:
            expected = c_tokens(declaration)
            if declaration.startswith('#'):
                count = directives.count(expected)
            else:
                count = sum(tokens[i:i + len(expected)] == expected for i in starts)
            require(count == 1, f"{filename}: modeled dimension or type changed ({declaration})")


def function_source(source, name):
    """Extract complete function definitions with balanced braces."""
    source = strip_comments(source)
    pattern = re.compile(r'(?:[A-Za-z_]\w*\s+)+' + name + r'\s*\([^;{}]*\)\s*\{')
    matches, starts, _ = declaration_tokens(source)
    bodies = []
    for i in starts:
        signature = pattern.match(source, matches[i].start())
        if signature is None:
            continue
        level = 0
        for token in matches[i:]:
            if token.start() < signature.end() - 1:
                continue
            if token[0] == '{':
                level += 1
            elif token[0] == '}':
                level -= 1
                if level == 0:
                    bodies.append(source[signature.start():token.end()])
                    break
    require(len(bodies) == 1, f"expected one function named {name}")
    # Keep token boundaries, so whitespace/comments are ignored while e.g.
    # two separate '+' tokens cannot become the increment operator.
    tokens = c_tokens(bodies[0])
    return hashlib.sha256('\n'.join(tokens).encode()).hexdigest()


# The models cover these handwritten expressions and their surrounding
# control flow. A source change requires re-review before updating the pin.
SOURCE_PINS = {
    "field_portable.c": {
        "fe_reduce": "0e5f043c9859d0cee62adb9a10ca73b3c9f57ea933c88faa462126508047146c",
        "fe_add": "f2ad27de5adaf96c708d607e9df203e8eda521a86cfd76299007fe3a0bd3dbfc",
        "pack": "838f968bac0a778611241d4777cb6644e93de5654452bd0a7ec839419646df86",
        "unpack": "6c481b24ce3852fcdf232abef6a82a6de3c05b8bb6c6b8c49c9f668a15fb56b4",
        "combine": "c54a7cd5b34bb1fa9eaa1ce58e67a9db6e94cdbe8b5f06f6c00f170089be2d57",
        "fe_mul": "a6645368096a6d9288cd5fafc7c304931b3b74bce3f3dcce5d0b692033564811",
        "fe_square": "4e4095b4fdf2f8c764228487cd3d3594be3b5767396c3320c54bb4c0a899803c",
    },
    "field_wide.c": {
        "fe_is_zero": "ebec29105eecd1e458016f779309bcc1c6cf7a2d39fa64d47d0cb8e2666a42dd",
        "fe_import_words": "977af5994cdefc5ab66ea8b68d0b7d06f1960046ac19a0fd122d4115baa86f0c",
        "normalize_wide": "8264ab6f16e0b98704d5fe87f6794ae53756894815e58b72113fb09428f97752",
        "contract": "0dce099c5d7b32ac2987ac1b5a8391ce85f410f8b76d3202c842e9fcf9869f4f",
        "fe_export_words": "8030a3f08fc36284d3d992ea88d12bb4d0c7687e9cd381f157c0246746efa258",
        "partial_carry": "2f4dc417e8db46f89bb6feceaa2b77368a7c29378c09c8272810bc6d80527e84",
        "fe_add": "9c699dceae01311443e856d6871ba0c0b969ac9f29045e72f9e264b505773555",
        "fe_sub": "108d05fabc1ec775d62cbcd61e45ba0d24208ae0180c471d779b9d8b23820dd0",
        "fe_scale_pow2": "5cfd528d90ab206efcd1b695f3c886346183e01432b49e0118e676939aa19a25",
        "reduce_wide": "b97263b5449e203e035f7bac90215540ff3b01509772b8a23bda9a4901828249",
        "wide_mul_columns": "fd8cd95bcae702a467d0a3aa9f3294e412e23c97524bf46d6a4533b15ee41300",
        "fe_mul": "02fb0b0738ea13ce891785bcf71eebecff8e988a7bafba9b9401d22e14473b5f",
        "fe_square": "d347e1aad5314625c5161f5c498bbc6acb6d91edb8964d10e79a4fb7111ff117",
        "fe_mul3_sum_diff": "6e10d71d32170c7dad16e887b3035599ced8b8690ac1dd1ad5b93c68318d4af3",
        "subtract_scaled": "9937290dfbf198fd7adb7ba403279a49fb745cdf1f5d9b989f1865c89e90781c",
        "fe_square_sub_scaled": "ddb9151a22253c54ca37860149128914d9a70e0af5242983d2dcb4f964cc8d28",
        "fe_square_sum_sub_sum": "1748a196f681519aca1cf3be0ff5235a7f4d0e942594df8429affdcf048eae4f",
        "fe_jacobian_double_y": "c09fa85cbeb8203077fe07b114fee08a165f9016d4bf633c99d37410796d0fd0",
    },
    "field.c": {
        "fe_sub": "6a8e64c8ab02cf4903e4f2efbf0f12ace9d2be5392b7c8d07fcafc69a7cc6423",
        "fe_scale_pow2": "ad337d4e7ef7f197730c6fe4bf4f9c7afe5e44d8ff97011dfdc9ebf8fd0b4fd0",
        "fe_mul3_sum_diff": "95a2d51f5dd5daefcef18bb75b6cf42aba279058571dfe03133c94bced95b526",
        "fe_square_sum_sub_sum": "e16221b2d0e1dc0a77d0c89dbc19426b1093877cb10054247a329c3004b14df8",
        "fe_square_sub_scaled": "ed9e48ebe52bf47d521ef0e6a696bf84f43a4fa011d11b777abdcd93a98d1ce0",
        "fe_jacobian_double_y": "c7b697a87e93032e4c5a1c4137f2c0167c428e1c98e0dc6717e5eda42b5f8cc9",
        "fe_inverse": "b9aaf894f4ae15e0e6fad46c8c76e610201fe01d5de7983908ed4bead1391841",
    },
    "x86_64/field_words.h": {
        "native_pack": "78d6293d5885cc9db86c64b91fc49f5ad71174523a305eed8a8daf41f8786510",
        "native_unpack": "cdeb9de97855163239f803301db0399a8d899bde0e0076d91cacf2447c0ed845",
    },
    "limbs.h": {
        "limbs_mask": "2594f1fa658668326f9b93046a7b732b3f09562162c3650e164f25397125bf95",
        "limbs_add": "76f9a24d2f03a29bff181a3c883bf7a79040cf20a2ba908a48c895e250cbce71",
        "limbs_sub": "c3b039ed280091483af531f689aa72d6e722d3b48e9f0b8dbfad3e57409a31dc",
        "limbs_select_masked": "e9ec213880c07f3d3eb2b74843c2e45725fe6b0a8fd2caf0faead8e558781960",
        "limbs_select": "76101c38590e13d2fee3fad65d56ea768aeb872b0c2ecd07292326f6c0245414",
        "limbs_mul": "a122e506c2c97bdb578e88183d92c5f910499e40dd2016119a6d3a23e1f39e33",
    },
    "field.h": {
    },
    "scalar.h": {
    },
    "scalar.c": {
        "scalar_reduce_once": "6a9a4a993c8bbe8e94aa42b3bf5796dc5aac49b87b63ee7b36b7c7b0b64775ce",
        "scalar_montgomery_mul": "47122c087b5aedcdabbdcbf629afe6c8e5cae251c723a84ad9520c3e4df1f170",
    },
    "scalar_wide.inc": {
        "scalar_unpack_wide": "4f86db30c955685e99d99e88967048ae5e7d07c704c841d8bdf1d88c80630201",
        "scalar_montgomery_mul": "7041d58cef93702f873d558c2dbcba733ac4baef8904c3d75f0659960a80b6f0",
    },
}


def check_source_pins(sources):
    for filename, pins in SOURCE_PINS.items():
        for name, expected in pins.items():
            actual = function_source(sources[filename], name)
            require(actual == expected, f"{filename}:{name}: model source pin changed; review model correspondence")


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
    sources = {file: (source / file).read_text() for file in set(SOURCE_PINS) | {"scalar.c", "scalar_wide.inc"}}
    check_source_pins(sources)
    check_constants(sources)
    check_field_boundaries()
    check_fused_identities()
    check_portable(portable)
    check_wide(wide)
    check_scalar(sources["scalar.c"], sources["scalar_wide.inc"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
