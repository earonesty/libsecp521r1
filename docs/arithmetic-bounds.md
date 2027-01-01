# P-521 arithmetic model checks

The command below verifies exact polynomial coefficients, modular identities,
and integer range obligations for the product columns and their surrounding
arithmetic. Python 3 is sufficient.

```sh
python3 tools/check-arithmetic-bounds.py
python3 tests/arithmetic_bounds.py
```

The checker reads the checked-in generated C statements directly. It accepts
only their straight-line unsigned multiply, shift and sum grammar. It
constructs polynomial coefficients without sampling inputs and compares
them with an independent ordered-pair convolution of all input digits.
Every intermediate generated shift, multiplication and accumulator is
bounded in its declared word type. Cross-term subtractions in the Karatsuba
models have nonnegative coefficients after each subtraction. The modeled
folded columns equal the direct convolution coefficient by coefficient.

The hand-written arithmetic surrounding these generated statements is
represented by explicit mathematical models. The checker guards their
correspondence to the reviewed C with exact SHA-256 file pins for the
relevant implementation files and headers. These cover the complete
preprocessor structure, declarations and function bodies, including
both field-backend branches. The exact byte review boundary avoids
approximating C preprocessing.

A change to any pinned file, including its comments, requires reviewing
the affected model and refreshing the corresponding digest. Use the
unmodified source archive or a checkout that preserves LF line endings.
For a reviewed source edit, update the model when needed, compute the
file's SHA-256 with a command such as `sha256sum src/field.c`, refresh
its existing entry in `SOURCE_PINS`, and run both checks above.

The mutation tests exercise changed generated coefficients, excessive
pre-cast shifts, altered hand-written arithmetic and Montgomery constants,
and changed dimensions. They also cover inactive alternate declarations or
functions and macro substitution inside a typedef. Generated statements
are checked directly, so harmless comments within their grammar still pass.
Noncanonical integer literals and C trigraphs are rejected.

## Field assumptions and obligations

The modulus is `p = 2^521 - 1`. The portable product inputs fit into 521
bits and the ordinary portable subtraction and scaling inputs are canonical
representatives in `[0,p-1]`. For wide arithmetic every redundant radix
digit is in `[0,2^60-1]`. The scaling shift is 1, 2 or 3.

| Operation | Checked algebra and range obligations |
| --- | --- |
| Portable multiplication and squaring | Two nine-digit half products and the product of sums reconstruct the 18 radix-`2^29` folded columns. Every generated pre-cast shift fits in 32 bits, every product and combination fits in 64 bits, and the incoming carries fit in 64 bits. The first carry pass folds at bit 521, the second pass maintains the input range for the final Mersenne reduction. |
| Wide multiplication and squaring | The four-plus-five split and direct square yield the folded nine radix-`2^58` columns. Pre-cast shifts fit in 64 bits. Half-product, cross-term and combined-column arithmetic fits in 128 bits. The three-chunk reducer preserves the modular positional weights and bounds every output digit below `2^60`. |
| Wide fused triple-sum-difference | The loose difference adds `10p` using nonnegative digits and multiplies by the triple sum. Every sum and subtraction fits in 64 bits. The product and reduction satisfy the same wide-column obligations. |
| Wide fused square operations | The `128p` bias in each column covers the scaled subtrahend or the sum of two subtrahends. The resulting columns fit in 128 bits and reduce to valid redundant digits. |
| Wide fused Jacobian doubling y | The loose difference adds `10p`. The scaled square fits under the unsigned multiple-of-`p` bias in every column, and adding the remaining bias to the product fits in 128 bits. The modeled result equals `alpha*(4*beta-x)-8*gamma^2` modulo `p`. |
| Wide add, subtract, scale and contraction | Positive subtraction bias represents `16p` and covers the largest subtrahend. Shifts and partial carries fit in 64 bits and keep output limbs below `2^60`. Contraction's first carry is at most eight, and the second fold is bounded by `p`. The zero test's candidate multiplier is unique in its supported range. |
| Field boundary | The bit-position models for portable packing/unpacking, wide import/export and native 32-/64-bit word conversion preserve each selected bit. Portable modular scaling rotates 521 bits and preserves canonicality. The native inverse's all-zero/all-ones mask substitutes one for zero and restores the zero result. |

The portable fused operations compose the portable add, subtract, scale,
square and multiply kernels. The wide fused expressions have separate
modular polynomial and range checks because they operate directly on
redundant digits and folded columns.

The maximum folded column bit lengths computed by the checker are:

| Operation | Bits in maximum column |
| --- | ---: |
| Portable multiply / square | 64 |
| Wide multiply / square | 125 |
| Wide triple-sum-difference | 128 |
| Wide square-minus-scaled | 125 |
| Wide square-sum-minus-sum | 127 |
| Wide Jacobian doubling y | 128 |

These are upper bounds over complete input digit intervals, including
maximum-width redundant limbs.

## C multiplication and squaring checks

The [field harness](../tests/field_products.c) runs the actual C packing,
column, recombination and reduction code together. CBMC ranges over all
ordered pairs of radix positions on each backend. Multiplying two unit
digits isolates one coefficient. Squaring a sum of two units additionally
exercises the doubled mixed coefficient and both diagonal terms. The
reference computes bit weights using only the exponents and the identity
`2^521 = 1 mod p`. These sparse results fit below the modulus.

This checks how the compiled C expressions route the polynomial terms.
Lifting a basis identity to arbitrary inputs requires the degree, range
and reduction arguments above. A pair of unit inputs alone cannot detect
carry errors that appear only on larger digits. A separate check covers
every pair of redundant wide inputs below `2^60` per limb for addition and
subtraction. It verifies the biased difference, the exact digit and carry
at each position including the wrap at bit 522, and the output limb bound.

Run `bash tools/check-native-wrappers.sh` with the CBMC release pinned in
the assembly proof workflow to repeat the checks.

## Scalar Montgomery obligations

The model reads the P-521 order, half-order, Montgomery conversion constant
and both low-word inverse constants from the C source. It checks the
constants against the independent order and `R=2^544`.

For an unreduced input `a<R` and canonical input `b<n`, the modeled
multiplication row is bounded by one full word product plus a stored word
and a carry. This fits in a double-width accumulator. The tail carry of
each reduction row is at most one. The portable schedule cancels seventeen
32-bit words. The wide schedule cancels eight 64-bit words and one 32-bit
word, using the low half of the inverse for the last step.

For a cancellation word of width `w`, the inverse constant satisfies
`1 + n*inverse = 0 mod 2^w`. Thus each correction clears
the next low bits. The modeled total correction multiplier is less than
`R`, and the initial product plus all corrections is less than `2Rn`.
The division by `R` gives a quotient less than `2n`, so the single
conditional subtraction suffices. The modeled quotient extraction in both
word layouts begins at bit 544 and fits into the 17-word scalar. The
Montgomery congruence follows from adding a multiple of `n` before
dividing by `R`.

Run `python3 tools/check-montgomery.py` with the same CBMC version as the
[wrapper contracts](assembly-proof.md#c-wrapper-contracts). It extracts the
two inner carry steps, correction tail, factor calculation and quotient
selection from each backend. The checked [C harness](../tests/montgomery.c)
compares each stored digit and outgoing carry against a 130-bit integer
sum. It permits every incoming word, stored word and widened product up to
`(2^w - 1)^2`. This includes every word product in the two kernels.
The tail consumes the last carry and the previous row's single overflow
bit. It must return another single bit. Multiplying the digit equations by
their positional weights and summing cancels each intermediate carry.

CBMC checks the final half-word mask for all wrapped factors, the low-word
inverse identity, and the exact quotient slice of an arbitrary double-width
buffer against a 1152-bit reference. The checker abstracts the two widened
multiplies and the intentionally wrapping inverse product. The range and
cancellation model above supplies their integer interpretation. These
local C contracts assume the outer row order and initialized storage.
End-to-end refinement still requires composing the row invariants with
the actual caller, memory and aliasing contracts.

## Scalar blinding and group formulas

The same exact-integer checker covers the blinded scalar encoding
`a + b*n` for canonical `a` and every 128-bit multiplier `b`. The
modeled schoolbook correction rows sum to the exact blinded integer,
each row reads initialized limbs and writes its new carry word, and
the complete product fits in 649 bits. The big-endian byte weights
are checked for the 66-byte and 82-byte encodings.

The group models use independent polynomial variables for the affine
coordinates and projective denominators. Given correct field operations
and a valid finite P-521 base of order `n`, the checker verifies:

- Homogeneous and Jacobian conversion preserve the affine coordinates
  and transform the curve equation by the appropriate power of the
  denominator. The two selected infinity representations satisfy their
  respective projective curve equations. Scaling by a nonzero field
  element preserves the homogeneous curve equation.
- The modeled Jacobian doubling agrees coefficient by coefficient with
  the affine tangent expression after clearing its denominator. The
  general Jacobian addition and effective-affine path with a shared
  table denominator agree with the affine secant expression. In the
  latter path, writing the accumulator denominator as `Z=C*az` and
  using the inverse of nonzero `C` yields the original-curve output.
- The odd-multiple walk uses coefficients 1, 3, through 31 and the step
  2. Each addition operand differs from the other and its negative
  modulo `n`. Every resulting coefficient and cached double is nonzero.
  Under the group-law hypotheses, finite points have nonzero y,
  so the doubling denominator is nonzero. Unequal, nonopposite points
  have distinct affine x coordinates, so the walk's addition
  denominator and all recorded ratios are nonzero.
- Each successive denominator equals its predecessor times the
  recorded ratio. The modeled backward product `F` satisfies
  `Z_i*F=C` for every table entry. Multiplication by `F^2` and
  `F^3` preserves its affine coordinates at the common denominator.
  Multiplying by the inverse of `C^2` and `C^3` then supplies the
  affine arguments required by the native theorem. Complementing
  all 521 bits of a canonical nonzero y gives the canonical
  negative coordinate `p-y`.

These algebraic identities are checked before reducing modulo p. The
exact source-file pins cover the reviewed group and native-wrapper
implementation files and headers that the models describe.

The `secp521r1.native_preconditions` CTest uses the actual production
window reader and recoder. It exhausts all 65,536 two-byte words at
eight bit offsets and all feasible signed digit inputs at every row
of both scalar encodings. The weighted signed-digit constant is one,
and the encoded bits above bit zero each have their original weight.
This establishes the reconstruction of `k+1-(k&1)` under the checked
recoder and bit-length conditions. Subtracting the base point for even
k gives the intended scalar multiple.

The same test checks every actual odd-multiple table entry and cached
double, with both signs, for five combinations of distinct base
multiples and projective scales. It checks the common denominator's
inverse using the C field implementation. Each native-packed
coordinate is independently interpreted as an integer below p,
round-tripped through the native word representation, and compared
with the expected affine point from OpenSSL. This supplies compiled
C test evidence for the table and word conversions.

## Scope of verification

The generated-column coefficient and unsigned arithmetic checks operate on
the actual generated statements. The exact-integer bounds for the associated
hand-written algorithms and the exact source-file pins are a reproducible
model check with a reviewed C-to-model correspondence. The check assumes
the documented input ranges, unsigned word semantics and ordinary C
object/memory contracts. It uses no solver, random trials or foreign
arithmetic implementation.

The [CBMC harnesses](../tests/reduction_contracts.c) check the production C
packing and reduction routines with a 576-bit unsigned reference. Run
`bash tools/check-native-wrappers.sh` with the [pinned checker](assembly-proof.md#c-wrapper-checks).
The checks cover packing the low 522 bits into 29-bit digits, unpacking
arbitrary folded columns bounded by `35 * (2^29 - 1)^2` into a canonical
field element, and reducing every input in `[0, 2p]` with `fe_reduce`.
For the [wide reducer](../tests/wide_reduction.c), a 640-bit reference
checks all nine arbitrary 128-bit columns. The output limbs stay below
`2^60` and the exact difference between the input and output equals
the discarded high digits times `2^522 - 2 = 2p`.
For either Montgomery kernel, `scalar_reduce_once` is checked on the
whole interval `[0, 2n)`. The kernel models must establish these input
bounds independently.

Remaining proof work includes a formal semantics-level proof that the
complete C routines refine these models, caller preservation of
representation invariants and aliasing, and whole-call native wrapper
refinement including machine-level memory-layout obligations.
The [assembly proof input checks](assembly-proof.md) cover the upstream
native routine bytes, C wrapper contracts and the incomplete-addition
scalar-prefix bound separately. The [fixed-schedule inversion checks](inversion-bounds.md)
cover its integer recurrence, range and schedule obligations under reviewed
source correspondence and the termination theorem. Existing differential
and sanitizer tests continue to exercise the compiled library.
