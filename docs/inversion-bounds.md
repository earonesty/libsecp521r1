# Fixed-schedule P-521 inversion model

```sh
python3 tools/check-inversion-bounds.py
python3 tests/inversion_bounds.py
```

The checker uses exact Python integers and symbolic coefficient checks for
the reviewed integer model of `src/inverse.c`. It checks exact SHA-256
source-file pins for that implementation, both production callers, and
their relevant handwritten dependencies. It also reads the P-521 modulus
and inverse constants and checks the fixed-width input word layout.
The mutation tests change the schedule, transition, corrections,
normalization, caller constants and word layout and require the checker to
reject them. Every edit to a pinned file, including whitespace or comments,
requires reviewing the model correspondence before explicitly updating
the source pin.

The model assumes the standard prime field modulus `p = 2^521 - 1` or
prime group order `n` and an ordinary representative `0 <= a < m`
for the selected modulus `m`. The public inverse constant is
`m^-1 mod B`, where `B = 2^30` for portable inversion and `2^62`
for wide inversion. The exact-width types and the wide implementation's
signed and unsigned 128-bit extension have the corresponding two's-complement
and unsigned modular arithmetic semantics. Caller buffer validity,
modulus primality and the representation invariants at the field and
scalar API boundaries are assumptions of this model.

## Schedule and transition matrices

The initial mathematical state is `(delta, f, g) = (1, m, a)`.
The implementation stores negative delta in an unsigned word. A divstep
selects one of three integer numerator matrices according to the sign
of delta and the parity of g, then divides both resulting rows by two.

| Condition | Numerator matrix | New delta |
| --- | --- | --- |
| Positive delta, odd g | ((0, 2), (-1, 1)) | 1 - delta |
| Nonpositive delta, odd g | ((2, 0), (1, 1)) | 1 + delta |
| Even g | ((2, 0), (0, 1)) | 1 + delta |

The checker expands the masked row updates in all four sign/parity
cases and compares them with the mathematical matrices. It checks the
affine negative-delta update, oddness of the new f, evenness of the
numerator of the new g, determinant two and row 1-norm at most two.
Consequently each divstep is nonexpanding in the maximum absolute value
of f and g. Because the selected first component is odd, subtracting
the odd component and halving the even component also preserve their
greatest common divisor.

The batch starts with the identity multiplied by `B / 2^s` for
`s = BATCH_STEPS`. The checker inductively bounds the row 1-norm of every
possible transition product by `(B / 2^s) * 2^i` after i steps. It follows
that the batch matrix coefficients fit in the signed word and have row
1-norm at most B. The batch matrix denominator is B. The low stored
digits determine each branch because the remaining congruence precision
drops by just one bit per step, and there are at least s low bits at
batch start. Unsigned wrapping and the logical right shift preserve
the congruence modulo the remaining power of two. The model checks
these precision and width conditions for every step. The magnitude of
delta is at most one plus the number of elapsed steps.

The termination result uses [Bernstein–Yang Theorem 11.2](https://gcd.cr.yp.to/safegcd-20190413.pdf#page=27)
as a mathematical premise. The checker verifies that both moduli and
every supported input satisfy the theorem's oddness and magnitude
hypotheses, and that each actual schedule exceeds its 521-bit step bound.

| Implementation | Batches | Steps per batch | Total |
| --- | ---: | ---: | ---: |
| Portable | 51 | 30 | 1530 |
| Wide | 26 | 59 | 1534 |

## Correctness of the coefficient recurrence

With d and e initially zero and one, respectively, the invariants are
`f = d*a (mod m)` and `g = e*a (mod m)`. The same matrix multiplies
both pairs. For either coefficient row (u,v), the implementation adds
a multiple of m to make the numerator divisible by B.

Let `c = u*I[d<0] + v*I[e<0]`. The correction is
`k = c - ((m^-1*(u*d+v*e) + c) mod B)`. The checker verifies
symbolically that both coefficients of the corrected numerator are
zero modulo B. As B is invertible modulo the odd modulus, division by
B preserves the pair of modular invariants. The source implements this
using the low digit of each coefficient and unsigned arithmetic for
the correction. The telescoping carry identities show that discarding
the zero low digit and returning the final signed top digit computes
the division of the full value by B.

For `d,e in (-2m,m)`, adding m to each negative input puts each adjusted
input in `(-m,m)`. The transition row 1-norm is at most B and the
subtracted residue is in `[0,B-1]`. The checker bounds the corrected
numerator strictly between `-2Bm` and `Bm`, so the next d/e
representatives remain in `(-2m,m)`. The corresponding integer bounds
for f/g are `[-m,m]`.

The checker verifies the signed correction, intermediate product,
accumulation and carry bounds for each radix. The final top-digit cast
follows from the telescoping identity and the resulting value interval.
It verifies the signed floor-division shift identities and the
bit positions and storage bounds for conversion between the raw
32-bit word representation and either signed radix layout. The
normalization checks cover both signs of the gcd, both carry directions
and the two passes of conditional addition. Adding m to a negative d
first puts it in `(-m,m)`; applying the sign of f and the second
conditional addition produces its canonical representative in `[0,m)`.

The termination theorem gives `g=0` and `f=+1` or `-1` for a nonzero
input under the prime modulus assumption. The modular invariant then
implies the normalized output is the inverse. For a zero input, the
no-swap transition repeats in every batch. The first transition row is
`(B,0)`, so the initial `f=m` and `d=0` persist exactly. Its
normalization returns zero.

## Compiled production checks

The ordinary CTest suite includes `secp521r1.inversion_batches`. It
compiles the private production inversion routines into a test translation
unit under the selected backend definition. Using full-precision
OpenSSL BIGNUM operations and unmasked mathematical divsteps, it compares
the entire batch matrix, delta, f and g after every batch. It independently
checks the coefficient congruences and strict signed representative
intervals at every batch. The final normalization and the ordinary
`inverse_fixed` entry point, including aliasing of input and output,
are checked against OpenSSL modular inversion.

Both moduli are exercised with zero, low scalars, values just below
the modulus, powers of two and their neighbors at digit boundaries,
and reproducible full-width inputs. These are finite differential
tests of compiled code, alongside the universal integer model obligations
above.

The checker is a reproducible algebraic and range model with reviewed
source correspondence and the external termination and primality premises.
It does not establish a machine-checked refinement from full C semantics
to the model, verify every caller's representation preservation, or
provide a compiler-level constant-time or erasure proof. Those remain
separate from this model.
