# P-521 engineering and verification checklist

[Libsecp256k1 v0.8.0][upstream] provides examples of API design, testing,
and arithmetic techniques. Links to its source identify the specific
code discussed. The [P-521 curve parameters][curve] come from NIST SP
800-186, and P-521 ECDSA follows [FIPS 186-5][ecdsa]. Release evidence
comes from P-521 tests, coverage, side-channel checks, and same-curve
benchmarks. Record runs or reports when reviewing changes and verify
the hosted CI result for each published increment.

| Area | Upstream reference | P-521 acceptance evidence |
| --- | --- | --- |
| Core and optional modules | `include/`, `src/secp256k1.c`, ECDH, recovery and extrakeys modules | Secret-key validation, creation and tweaks, point parsing, serialization, comparison, sorting and combination, ECDSA signing and verification, strict DER and compact signatures, low-S policy, ECDH, recovery, and x-only operations with a specified encoding. Test error returns, output contracts, and preallocated contexts. |
| Protocol-specific modules | Schnorr signatures (BIP-340), MuSig2 (BIP-327), ElligatorSwift (BIP-324), Silent Payments (BIP-352) | Record applicability per module and require a protocol specification, domain separation, interoperable vectors, and review for any P-521 adaptation. Existing Bitcoin encodings specify secp256k1. |
| Arithmetic and multiplication | `src/field*`, `src/scalar*`, `src/modinv*`, `src/group*`, `src/ecmult*` | Verify reduction modulo the P-521 prime and independently modulo the group order. Exercise the portable limb backend and any optimized backend against a big-integer oracle. Measure fixed-base precomputation and joint public multiplication. Any curve-specific optimization needs a P-521 derivation. |
| Secret handling | `src/ctime_tests.c`, `src/checkmem.h`, context randomization, constant-time table selection and clearing | Document secret inputs, declassification points, failure semantics and threat model. Exercise secret-key paths with taint analysis across optimized compiler builds, collect statistical timing data, and review blinding and clearing. |
| Correctness and coverage | `src/tests.c`, `src/tests_exhaustive.c`, `src/wycheproof/`, examples | Run pinned standards and Wycheproof vectors, differential tests, malformed input cases, and exhaustive group-law tests on a suitable small-order test curve where formulas are shared. Report line and branch coverage and account for untested branches. Run reproducible parser and API fuzz targets under sanitizers. |
| Performance | `src/bench*.c`, generated precomputation tables | Use libsecp256k1 as a reference for benchmark design and optimization techniques. Measure speedups against earlier P-521 builds. Use optimized OpenSSL P-521 EVP as the same-curve target for variable-base ECDH. Record compiler, flags, machine, iterations and variability. |
| Build, CI and documentation | `CMakeLists.txt`, `ci/`, `.github/workflows/`, `include/`, `examples/`, `SECURITY.md` | Run the same entry points locally and in CI. Cover GCC and Clang across releases, sanitizer and side-channel jobs, portable and optimized backends, multiple architectures, shared and static install consumers, and working examples. Document build, API, public encodings, implementation assumptions and security reporting. |

## Applicability of upstream modules

The core, preallocated contexts, ECDH, and ECDSA recovery have P-521
counterparts. P-521 also implements the extrakeys module's even-Y
representative, keypairs, and additive tweaks with a 66-byte field encoding.

| Upstream module | Curve or protocol dependency | P-521 work |
| --- | --- | --- |
| [Schnorr signatures][bip340] | BIP 340 uses secp256k1 points and scalars, 32-byte x coordinates, and tagged SHA-256 for nonce and challenge derivation. | An interoperable Schnorr suite would need P-521 encodings, domain separation, scalar derivation rules, and independently generated vectors. Changing the curve while retaining a 256-bit nonce derivation would restrict nonce support to a subset of the P-521 scalar space. |
| [MuSig2][bip327] | BIP 327 produces BIP 340 signatures and defines key aggregation, a pair of public nonces per signer, and session rules over secp256k1. Its specification warns that adapting it to other curves may be insecure. | A P-521 multisignature module needs a reviewed ciphersuite and test vectors for transcripts, signer state, nonce handling, and failure modes. |
| [ElligatorSwift][bip324] | The BIP 324 map and inverse use the secp256k1 curve equation and field, and transport sends two 32-byte components. | A P-521 point encoding with similar distribution needs a curve-specific construction, proofs of the encoding properties, and a wire protocol. |
| [Silent Payments][bip352] | BIP 352 derives shared secrets from eligible Bitcoin transaction inputs and derives outputs spendable through secp256k1 Taproot keys. | The P-521 library provides point operations and raw ECDH for other protocols. A payment protocol using P-521 would require its own transaction and address specification. |

## Initial P-521 baseline

On this host the initial P-521 field suite matched OpenSSL 3.0.13 BIGNUM for
10,081 input pairs. GCC coverage recorded 56 of 56 lines and 26 of 26 branch
outcomes in `src/field.c`. This measurement covers the initial field routines.

## Portable field arithmetic

The field implementation folds at bit 521 using the P-521 modulus from
SP 800-186 and keeps residues canonical. Like upstream, the field uses
safegcd for inversion and a fixed exponent for its square-root candidate.
The P-521 square-root exponent
`(p + 1) / 4` is a single power of two, so repeated squaring suffices. The
implementation verifies the candidate and clears the output for a nonsquare.

The field tests check both outcomes of each branch in the instrumented GCC
build, including invalid encodings, and compare results with OpenSSL BIGNUM.
The optional Memcheck test marks field operands secret and exercises the full
arithmetic path under optimized GCC and Clang builds. Field decoding is for
public input and may branch on the encoding. Clang 18 introduced a branch
during field reduction before the mask reload was added. Keep Memcheck in CI
to exercise the compiled mask and carry handling.

Squaring exploits symmetry by computing one triangle of the limb-product
matrix and the diagonal. It shares modular reduction with general
multiplication. Both operations pack the canonical input words into 18
radix-`2^29` digits. Karatsuba splits each input into two nine-digit
halves. It forms the two half-products and the product of the two sums
of halves, which gives the cross terms after subtracting the
half-products. Even the product of sums is bounded by nine products
of two 30-bit digits per column. When combining the three parts,
terms past bit 522 wrap with weight two. The combined column and its
incoming carry fit in 64 bits. The reducer folds at bit 521 and unpacks
back into canonical 32-bit words. The wide backend keeps the direct
folded columns for squaring and uses a four-plus-five-digit Karatsuba
split for multiplication, including the fused Jacobian products.
Each input sum has four doubled digits and an unpaired high digit.
The largest sum-product column has the weight of 16 original digit
products, so it fits in a 128-bit accumulator for all three callers.
The split uses 66 limb products per multiplication, down from 81.
The two backends share the column generator, which CI runs and compares
with the checked-in source.
The [arithmetic model checks](arithmetic-bounds.md) independently verify
the generated column polynomials, modeled accumulator and carry bounds,
and scalar Montgomery reduction obligations.

To compare multiplication and squaring on the same input chain, run the
benchmark in a Release build. It reports five CPU-time samples and
alternates the measurement order. Each sample compares the final field
values.

```sh
cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release -DSECP521R1_BENCHMARKS=ON \
    -DBUILD_TESTING=OFF -DSECP521R1_FIELD_BACKEND=portable
cmake --build build-bench --parallel
build-bench/bench_field 1000000
```

On the baseline Ryzen 9 8945HS host, the median of five one-million-operation
samples was 128.6 ns for generic multiplication and 111.0 ns for squaring with
GCC 13.3.0. With Clang 18.1.3 the respective medians were 120.7 ns and 123.7 ns.
These measurements cover field operations on one host.

The first radix-`2^29` implementation at `977d8ce` computed all
18 columns directly. Compared with `525ef07`, it reduced GCC Release
portable ECDH medians from 993–1,072 µs to 790–808 µs raw and from
1,221–1,334 µs to 969–982 µs blinded. Clang 18 was slower with that
implementation. The nine-digit split keeps the generated arithmetic
smaller and saves 81 digit multiplications per field multiplication
and 36 per square.

With the nine-digit split on the Ryzen 9 8945HS, each range below spans
two runs of six 450-operation samples on CPU 2. The starting revision
for both compilers is `525ef07`, before radix-`2^29` products.

| Release compiler | Raw before (µs) | Raw with split (µs) | Blinded before (µs) | Blinded with split (µs) | OpenSSL 3.5.10 EVP in split runs (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| GCC 13.3.0 | 996–1,070 | 798–805 | 1,226–1,232 | 988–993 | 239–246 |
| Clang 18.1.3 | 994–1,091 | 853–920 | 1,208–1,323 | 1,028–1,088 | 230–243 |

## Scalar arithmetic

Scalars are residues modulo the P-521 group order from SP 800-186, section
3.2.1.5. Operations use 17 unsigned 32-bit limbs with Montgomery radix
`R = 2^544`. The reduction follows [Handbook of Applied Cryptography][hac],
algorithm 14.32. The constants are derived from the group order `n`
as `R^2 mod n`, `-n^-1 mod 2^32`, and `(n + 1) / 2`.

The wide build packs temporary multiplication words into 64 bits and
uses 128-bit accumulators. Eight full-word corrections and one
32-bit correction cancel exactly 544 low bits. The correction multiplier
is `-n^-1 mod 2^64`, with its low 32 bits used for the final correction.
Both the product and the correction are below `R*n`, so the quotient
is below `2n`. Both backends use the same final conditional subtraction
and the same scalar representation. OpenSSL tests include operands
with internal Montgomery representatives just below `n`.

The upstream scalar layer uses specialized reduction and separate safegcd
inversions for secret and public operands. P-521 eliminates low words using
Montgomery reduction. Both P-521 backends use fixed-schedule inversion for
fields and scalars, including public scalars.
Field and scalar operations share fixed-width limb multiplication,
comparisons, conditional selection, and encoding.

The independent binary extended GCD reference is the modular inverse form
of [HAC algorithm 14.61][hac].
For Montgomery input `t = aR mod n`, initialize integer values
`(u,v) = (t,n)` and coefficients `(x,y) = (R²,0) mod n`.
Halving and subtraction preserve `t*x ≡ R²*u` and `t*y ≡ R²*v`
modulo `n`. Since `n` is odd, coefficient halving adds `n` to an odd
coefficient before shifting. At termination `u = 0` and, for nonzero
input, `v = 1`, so `y = a⁻¹R mod n`. The scalar tests compare the reference
and fixed-schedule inversion with OpenSSL, including zero and in-place output.

Before adopting safegcd, on the Ryzen 9 8945HS with GCC 13.3.0 Release,
`bench_scalar 3000`
measured median CPU times of 152.4 µs for fixed-exponent inversion and
14.8 µs for binary GCD over five alternating samples. This measures
inversion alone. Signing continues to call the fixed-pattern function.

With native-word Montgomery multiplication on the same processor and
compiler, the median fixed-exponent inversion time was 89.8 µs, compared
with 173.9 µs for the previous implementation in that session. The two
signing medians in `bench_api 200` were 401.5 and 460.4 µs on the native
path and 510.8 and 511.4 µs at commit `da4b8bd`. The spread reflects
variation between runs. Both builds used the wide field backend.

The upstream scalar decoder reports overflow while reducing the input. The
P-521 layer provides both a strict decoder that clears its output at or above
`n` and a decoder that reduces any 66-byte value. Both accept zero as an
arithmetic value. Private-key APIs must also require a nonzero scalar. The
scalar suite gets the P-521 group order from OpenSSL and covers the order and
half-order boundaries, noncanonical 528-bit inputs, output aliasing,
inversion, and arithmetic against OpenSSL BIGNUM. Memcheck marks encoded
scalar inputs secret and exercises both decode paths, arithmetic, comparison,
selection, and encoding.

### Fixed-schedule inversion

The inversion implementation batches [Bernstein–Yang divsteps][safegcd]
using the signed radix approach in the pinned libsecp256k1
[wide][modinv64] and [portable][modinv32] implementations. Both start
with `δ = 1`. Theorem 11.2 requires at most
`floor((49 × 521 + 57) / 17) = 1505` steps for either P-521 modulus. Wide
inversion uses nine radix-`2^62` limbs and 26 batches of 59 steps (1534).
Portable inversion uses 18 radix-`2^30` limbs and 51 batches of 30 steps
(1530). Matrix and coefficient operations use fixed control flow for
field and scalar inputs, including zero.

For modulus `m` and input `a`, the integer pair starts at `(m,a)` and the
coefficients at `(0,1)`, so `f ≡ d×a` and `g ≡ e×a` modulo `m`. The batch
matrix has row 1-norms bounded by the inversion radix `B`. Before dividing
a coefficient by `B`, the code adds `m` to negative coefficients and
subtracts a multiple of `m` chosen using `m⁻¹ mod B` to clear the bottom
digit. The correction stays between zero and `B−1`, which keeps each
result in `(-2m,m)`. The working sums fit in signed 128-bit values for
`B = 2^62` and signed 64-bit values for `B = 2^30`. Unsigned shifts
implement floor division for signed values. Once `g` is
zero, the sign of `f` selects the sign of `d`. Two fixed carry passes
return a value in `[0,m)`. A zero input leaves `d` zero.

The field boundary normalizes redundant limbs before inversion and the
scalar boundary converts out of and back into the existing Montgomery
representation. Tests compare with OpenSSL BIGNUM and the scalar binary
GCD reference, including radix boundaries, maximum-width field limbs,
and in-place output. Optimized Memcheck runs mark the input values secret.

Two alternating GCC 13.3.0 Release runs per build on CPU 2 of the Ryzen 9
8945HS reduced scalar inversion medians from 79.8–81.3 µs at `f04f5e6`
to 4.9 µs in `bench_scalar 500`. The paired OpenSSL ECDSA benchmark measured
113–114 µs for signing, 113–120 µs for signing with a randomized context,
and 222–239 µs for verification. OpenSSL 3.0.13 EVP measured 215–226 µs
for signing and 409–424 µs for verification in the corresponding runs.
In the paired ECDH benchmark, raw medians fell from 238–242 µs to 233–235 µs
and blinded medians from 288–291 µs to 279–281 µs. OpenSSL EVP measured
about 244 µs in the runs with wide inversion. Both comparisons used
500 operations per sample and the same four test cases for each build.

The portable implementation was measured on the same processor and CPU
with 300 operations per sample. Against the portable build at `f04f5e6`,
its two-run scalar inversion medians fell from 140–141 µs to 7.3–7.5 µs.
Paired signing medians fell from 473–482 µs to 295–301 µs and blinded
signing from 479–483 µs to 299–302 µs. Raw ECDH fell from 1,007–1,025 µs
to 957–979 µs. The OpenSSL EVP comparator on this host uses its own
native field implementation.

## Point arithmetic and encoding

Upstream covers the same group operations with secp256k1-specific Jacobian
formulas. P-521 uses homogeneous projective coordinates with the complete
addition and exception-free doubling formulas in algorithms 4 and 6 of
[Renes, Costello, and Batina][rcb]. Addition uses one formula for ordinary
pairs, infinity, equal points, and inverse pairs. The test suite compares
these cases and randomly generated points with OpenSSL, including equivalent
projective representations and in-place operations.

Secret variable-base multiplication uses five-bit signed windows and scans
all 16 odd multiples for each lookup. The pinned libsecp256k1 also uses
signed digits for secret multiplication, with further acceleration from
its curve endomorphism. P-521 rounds 521 scalar bits or 649 blinded bits to
a whole number `B` of window bits, then takes the windows of
`floor(k/2) + 2^(B-1)`. Reading each window `d` as `2d-31` reconstructs
`2*floor(k/2)+1`. A masked final correction subtracts one copy of the
base point when `k` is even. This identity holds over the integers, so
it also works with the extended, unreduced blinded scalar.

The variable-base accumulator stays in Jacobian coordinates across windows,
as in OpenSSL. The five doublings per window use the [Jacobian a=-3 formula
`dbl-2001-b`][jacobian-double]. Window addition uses the mixed form of
the [Jacobian `add-1998-cmo-2` formula][jacobian-add]. Each entry stores
two coordinates and its Jacobian double. The table stores one common
denominator `C`. For a window addition, interpreting the accumulator as
`(X:Y:Z/C)` and the table point as `(Xb:Yb:1)` gives points on the
isomorphic curve with coefficients `a*C^4` and `b*C^6`. The mixed
formula uses powers of `Z/C` for its intermediate terms. Its output
denominator on the original curve is `Z*h`, so doubling and the late
exception masks continue to work in the original coordinates. The
infinity masks take precedence over equality, and inverse pairs yield
`Z=0`.

The odd-multiple table walks `P, 3P, …, 31P` in Jacobian coordinates,
reusing the cached powers of the fixed step `2P`. Each addition records
the factor between its input and output denominators. Starting from the
last entry, backward products of these factors rescale the other
entries to its denominator, following [libsecp256k1's use of a common
denominator][upstream-odd-table]. P-521 inverts that denominator once for
the mixed additions. The input projective scale participates in the
walk and the resulting table coordinates. Scalar blinding still adds
a random multiple of the group order before recoding.

The homogeneous-to-Jacobian map is `(X:Y:Z) -> (XZ:YZ²:Z)` for finite
points, and a mask selects `(1:1:0)` for infinity. The accumulator
returns through `(X:Y:Z) -> (XZ:Y:Z³)` for the final homogeneous parity
correction. The order-seven exhaustive build uses general Jacobian
addition for the table walk because the walk encounters equality and
infinity on that subgroup. The suite checks every table entry and its
double, both signs and both addition modes for every pair at four
scales, and a full window at every point and scale.

The pinned libsecp256k1 [constant-time multiplication tests][upstream-ecmult-const]
cover scalar edges and random points. [OpenSSL's P-521 signed-window
comments][openssl-p521] identify an equal-point case near the group order.
A signed prefix of `n+46` adds `23P` to `23P`, while a prefix of `n`
adds opposite points and reaches infinity. The group test places both
prefixes at each of the 26 blinded windows that can reach the order. It
checks both scalar parities against OpenSSL, for 104 cases covering the
exceptional additions and the final parity correction. For earlier
cancellation cases it also checks that the remaining windows recover
from an infinity accumulator.

The early windows can omit the double from the table scan and skip
exception masks. After the first digit, the accumulator coefficient
`A` is a positive multiple of 32 before adding the next odd digit `d`.
With `r` windows below that digit, the signed integer is
`32^r*(A+d)+L` with `|L| < 32^r`. If the encoded scalar has at most
`520 + 5r` bits, then `A < 2^520 + 32 < n-31`. In that range,
`A` and `d` are nonzero and neither `d` nor `-d` can equal `A`
modulo `n`. The formula still returns `Z=0` for an infinity base.
The cutoff uses only the window number and encoding length. The
order-seven build keeps the masks at every window because its
subgroup uses a different order.

The blinded differential suite also constructs the signed integer
`(n+46)*2^125+1` using blinding multiplier `2^125`. This reaches
the equal-point case with 25 windows remaining. Moving the cutoff one
window later made this test fail against OpenSSL. Skipping exception
handling with 13 windows remaining also made the expanded suite fail.

On the same Ryzen host and CPU 2 with GCC 13.3.0 Release, two alternating
runs per build of six 1,000-operation samples measured raw medians of
216.2–220.0 µs at `21499a6` and 207.3–207.5 µs with the cutoff.
Blinded medians moved from 261.7–263.7 µs to 255.4–257.3 µs.
The optimized OpenSSL 3.5.10 EVP path measured 218.9–220.0 µs in the
runs with the cutoff.

With the paired benchmark on the same host and core, raw ECDH medians
went from 1,042–1,117 µs at `2104253` to 806–818 µs after the coordinate
change. Blinded medians went from 1,275–1,361 µs to 959–985 µs.
OpenSSL EVP medians across these runs were 277–295 µs.
That first Jacobian change converted the accumulator around the doublings
in every window. The current path converts the table at setup and the
accumulator once at the end.
Two alternating runs per build on the same core, with six 500-operation
samples per run, reduced raw medians from 369–381 µs at `80f0fcf` to
354–359 µs and blinded medians from 459–462 µs to 424–427 µs. OpenSSL EVP
measured 244–248 µs in the runs with the new Jacobian accumulator.

The doubling formulas also scale field residues by powers of two.
Since `2^521` is one modulo the field prime, a fixed 521-bit rotation
implements each scale directly in the canonical representation.
OpenSSL BIGNUM tests cover shifts of
one through three, including in-place updates and bits that wrap.
Two alternating runs per build with the same paired workload measured
raw medians of 764–799 µs at `2188f39` and 652–653 µs with rotations.
Blinded medians were 920–935 µs and 792–815 µs, respectively. OpenSSL
EVP measured 253–255 µs in the rotation runs.

The wide backend also takes a reduction technique from [OpenSSL's P-521
implementation][openssl-p521]. It splits each 128-bit product column into
radix digits independently and folds the resulting short carries. The
field differential test includes `(p - 2)(p - 2^520)`, whose second fold
spills before yielding one. On the same paired benchmark, this brought raw
medians from 647–655 µs to 567–574 µs and blinded medians from 784–797 µs to
683–685 µs. OpenSSL EVP measured 245–249 µs in the corresponding runs.
Combining the second carry fold with packing further reduced raw medians
from 561–566 µs to 537–539 µs and blinded medians from 678–698 µs to
647–661 µs. OpenSSL EVP measured 247–249 µs with the combined pass.

The Jacobian doubling path also borrows OpenSSL's technique of combining
scaling and subtraction with wide products before reduction. Its arithmetic
expressions are shared by both backends. Wide multiplication by a small
factor scales one operand up front. Small shifted residues are subtracted
after adding `128p` to the product columns.
The field tests check these operations against BIGNUM, including in-place
outputs and maximum-width redundant limbs. On the same paired workload
with six 500-operation samples per run, wide raw medians fell from
347–349 µs at `4a644e4` to 305–310 µs, and blinded medians from 421–423 µs
to 364–372 µs. OpenSSL EVP measured 247–248 µs in the fused-operation runs.
Inlining the wide column generation and reduction reduced raw medians
from 303–322 µs to 272–273 µs, and blinded medians from 367–397 µs to
328 µs, in two alternating runs per build with six 550-operation samples.
OpenSSL EVP measured 245–247 µs in the runs with inlining.

The next doubling refinement keeps the sums that form `3(X+δ)(X−δ)`
in product-column form. It computes `Z' = (Y+Z)² − γ − δ` and subtracts
`8γ²` directly from the wide `Y'` product. Both optimizations use the
Jacobian formula and carry techniques in OpenSSL. The wide tests include
maximum-width redundant limbs to exercise the larger intermediate bounds.
In two runs per build with six 450-operation samples, raw ECDH dropped from
269–270 µs at `cad9642` to 251–255 µs. Blinded medians fell from 330–333 µs
to 304–305 µs. OpenSSL EVP measured 245–249 µs, leaving a raw ECDH gap of
about 2.3% in those paired runs. Another series on the same host returned
higher latencies for both libraries and a 2.8–3.9% raw ECDH gap.

The wide `Y'` calculation now multiplies the loose digits of
`4β − X' + 10p` directly by `α` before subtracting the scaled square.
OpenSSL likewise defers the carry pass on this operand. With radix
`B = 2^58`, its digits are below `21B`, and each resulting
product column is below `1428B²`. The scaled square is below
`2176B²` per column. The unsigned bias is a multiple of `p` whose
digits fit between those square bounds and `2304B²`, so the
combined columns fit in 128 bits. BIGNUM tests exercise the largest
redundant limbs with a zero square and with a zero product.

The [isolated Release comparison](#openssl-p-521-ecdh-target) loaded
`f8fd84b` as the reference for the fused path at `a387c2f` and used
OpenSSL 3.5.10 EVP as the same-curve control. On the Ryzen 9 8945HS,
twenty samples of 400 derivations rotated the operation order on each core.

| Compiler and core | Raw before (µs) | Raw fused (µs) | Blinded before (µs) | Blinded fused (µs) | OpenSSL EVP (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| GCC 13.3.0, CPU 2 | 204.6 | 199.5 | 250.7 | 244.4 | 219.3 |
| GCC 13.3.0, CPU 4 | 207.3 | 202.4 | 252.7 | 246.3 | 222.1 |
| Clang 18.1.3, CPU 2 | 215.2 | 212.8 | 261.8 | 262.7 | 218.6 |
| Clang 18.1.3, CPU 4 | 215.1 | 214.2 | 262.8 | 261.5 | 219.1 |

Paired median changes were 2–3% faster in GCC. Clang changed by at most
1.1% in these runs.

The table scan now computes one mask per entry and combines every byte of
the selected entry before storing it. It visits the same addresses for
every digit and clears the temporary mask array. On the Ryzen 9 8945HS
with GCC 13.3.0 Release, raw ECDH beat OpenSSL 3.0.13 EVP in both runs on
each of two cores. Each run used six samples of 500 operations and kept
both libraries on the same core.

| CPU | Prior raw (`cbe161b`) | Raw with new scan | OpenSSL EVP in new runs | Blinded with new scan |
| --- | ---: | ---: | ---: | ---: |
| 2 | 266–273 µs | 252–254 µs | 261–262 µs | 303–305 µs |
| 4 | 251 µs | 240 µs | 245–246 µs | 285–286 µs |

The raw medians were approximately 2–3% below OpenSSL's. The randomized
context continues to use the 649-bit scalar schedule and projective blinding.
On CPU 4, the Clang 18.1 shared Release build measured 252–254 µs raw
against 264–267 µs for OpenSSL EVP in two additional runs with the same
sample size. Its blinded medians were 300–304 µs.

Memcheck covers table selection, point arithmetic and affine conversion
with secret scalar and coordinate inputs. OpenSSL differential tests cover
unblinded and maximally blinded scalar inputs, including in-place output.
Two alternating runs per build on the Ryzen 9 8945HS measured portable
ECDH medians of 1,708–1,806 µs before and 1,608–1,616 µs after the change.
Wide medians were 1,196–1,287 µs before and 1,166–1,189 µs after.
The baseline is `afe7f96d6a924719429d9a9a46be794f8e10b1f8`. Both builds
used GCC 13.3.0 Release and five 350-operation samples of the same
`bench_api` ECDH workload with fixed CPU affinity.

Finite point encoding follows [SEC 1 v2.0][sec1], sections 2.3.3 and 2.3.4.
The profile accepts 67-byte compressed and 133-byte uncompressed encodings.
It rejects the point at infinity, hybrid prefixes, noncanonical coordinates,
and points that do not satisfy the P-521 equation. The curve has cofactor
one, so every finite on-curve point is in the prime-order group.

## Public keys and ECDH

The public key and tweak APIs follow the core libsecp256k1 operations in
`include/secp256k1.h`. This implementation accepts canonical 66-byte big-endian
private keys. The validated public key representation is opaque and copyable,
with explicit SEC 1 encoding for storage or exchange. Tweak failures and
point-at-infinity results clear the output. The installed shared library
exports the functions declared in the public header.

The [pinned libsecp256k1 ECDH module][upstream-ecdh] passes both shared
point coordinates to a hash callback and defaults to SHA-256 over the
compressed point. This library's `secp521r1_ecdh_derive` and
`secp521r1_ecdh_derive_with_context` pass both 66-byte coordinates to the
caller's protocol-specific derivation callback. The output length is
explicit, and failure clears the supplied output buffer.

`secp521r1_ecdh_raw` exposes the fixed-width x coordinate for protocols
that supply their own KDF outside the library. That coordinate is the
primitive output defined in SEC 1 section 3.3.1 and
[NIST SP 800-56A Rev. 3][key-agreement] section 5.7.1.2. The library
requires an explicit callback for the derivation entry points.

Both paths share public-key validation and secret multiplication. Like
upstream, they substitute scalar one for an invalid scalar and mask the
result before returning failure. A derivation callback must handle
secret coordinates in constant time and write only to the supplied
buffer. Use its output only after the enclosing ECDH operation succeeds.

The test suite runs all 661 pinned [Wycheproof EC-point ECDH cases][wycheproof]
through public parsing and raw ECDH. OpenSSL independently supplies both
coordinates for the derivation tests. The API suite also exercises
in-place output, invalid keys and peers, and a callback that writes only
part of its output before failing. Memcheck covers raw and callback
ECDH with secret keys, including the randomized-context path.

## ECDSA

The digest entry points take externally computed, byte-aligned hashes or
XOF output. Signing, verification and recovery use the leftmost 521 bits
when the input is longer, following [FIPS 186-5][ecdsa] section 6.4.
The SHA-512 entry points use the same implementation with a fixed
64-byte input length, preserving their nonce sequence and low-S output.

The nonce stream uses HMAC-SHA-512 with the reduced message representative
encoded as `bits2octets`. This uses the fixed-HMAC variant described in
[RFC 6979 section 3.6][rfc6979-variants] for digests computed with
another function. Generating a candidate takes two HMAC outputs because
the scalar is 521 bits wide. The retry rules and low-S normalization
follow the upstream signing structure, with only the candidate and
signature success decisions released for timing purposes. The
private-key validity flag is folded into the final result after those
decisions.

Like [libsecp256k1's nonce callback][upstream-nonce], the optional ECDSA
nonce function gets an attempt counter and may abort. The P-521 callback
receives the 66-byte reduced message representative and canonical key,
with a scalar-one substitute for invalid keys. It supplies a 66-byte
scalar in `[1,n-1]`. The signer retries rejected candidates, honors an
abort, and clears its outputs after 128 unsuccessful callback attempts.
The standalone and recoverable paths use the same signer with either a
randomized context or the context-free path. RFC 6979 vectors exercise
both nonce sources and OpenSSL verifies the resulting signatures.

OpenSSL verifies signatures over SHA-256, SHA-384, SHA-512 and a
synthetic 768-bit digest. The tests verify RFC 6979 SHA-256 and SHA-384
signatures, and exercise a digest above the group order, truncation
at the 521st bit, recovery, and zero-length rejection.

As with upstream, the default verifier rejects high-S signatures. Callers can
normalize high-S input when their protocol permits it. Compact signatures
are 132 bytes. Strict DER follows [RFC 3279][rfc3279] and caps valid encodings
at 139 bytes. The parser requires minimal, positive INTEGERs in the scalar
range and consumes the entire sequence. Upstream accepts some out-of-range
integer values as syntactically valid DER and represents them as invalid
signatures. This parser rejects them at the API boundary.

Tests check [RFC 6979 Appendix A.2.7][rfc6979], a retry vector, an
[RFC 4231 HMAC known-answer case][rfc4231], and OpenSSL verification of the
signed output. DER serialization also matches OpenSSL byte for byte. All 542
DER and 318 compact [Wycheproof signature cases][wycheproof] run offline,
including malformed encodings and arithmetic edge cases. Memcheck covers
signing with both valid and invalid secret keys.

## Recovery and public joint multiplication

Recovery follows SEC 1 section 4.1.6. As in the upstream recovery module,
bit 0 of the recovery identifier gives the parity of the nonce point and
bit 1 selects `x = r + n`. Signing adjusts the parity bit when normalizing
`s`. The recovery operation takes an identifier for the signature as
provided, including high-S input. Recovery tests compare the identifiers
with OpenSSL nonce points for RFC 6979 cases, cover both parities of a point
at `x = n + 1`, and reject out-of-field lifts and infinity.

Verification and recovery compute `u*G + v*Q` with an interleaved
windowed non-adjacent form (wNAF). An odd digit selects a signed odd
multiple and leaves the following window positions zero. Like upstream
Strauss multiplication, a generated affine table supplies the generator
multiples and a per-operation table supplies the multiples of the input
point. P-521 uses width seven for the generator and width five for the
input point. Both digit streams and the table indices depend on public
scalars. Signing, key creation and ECDH use the fixed-pattern paths.

The public accumulator also stays in Jacobian coordinates and shares the
same addition formula as variable-base ECDH. Affine generator entries
skip the terms involving the second point's powers of Z. The public
inputs allow branches for infinity and equal points. The exhaustive
subgroup suite tests all coefficient pairs, and the OpenSSL differential
suite separately covers equal inputs for projective and affine table
entries, inverse inputs, and zero coefficients.

Compared with `09f1c96`, the Jacobian accumulator cut verification medians
from 473–486 µs to 233–236 µs and recovery medians from 501–505 µs to
259–261 µs. These were two alternating GCC Release `bench_api` runs per
build on CPU 4, with five 500-operation samples in each run. OpenSSL 3.0.13
measured about 415 µs for P-521 verification in its separate `speed`
harness on that core. The paired ECDH benchmark still put raw medians at
241–242 µs versus 252 µs for OpenSSL in the runs with the public accumulator.

Verification matches the projective point `(X:Y:Z)` using `X = r*Z`
or `X = (r+n)*Z`, after rejecting infinity. Since the field prime
is less than twice the group order, these are the only affine
x-coordinates congruent to `r` modulo `n`. The second comparison is
allowed only when `r+n < p`. Tests cover a matching lifted point,
an out-of-field lift that would match if reduced modulo `p`, infinity,
and differential joint multiplication against OpenSSL with full-width
scalars and independently scaled projective inputs.

GCC 13.3.0 Release builds measured the following CPU-time medians in
microseconds over five samples of 200 operations on the Ryzen 9 8945HS.
Both revisions used the same `bench_api` source and CPU affinity.
The baseline is commit `36fe50a681533aec6748ddd769fa5acf7329d127`.

| Operation | Portable baseline | Portable wNAF | Wide baseline | Wide wNAF |
| --- | ---: | ---: | ---: | ---: |
| ECDSA verification | 1,988.1 | 1,663.2 | 1,505.0 | 1,274.2 |
| ECDSA recovery | 2,033.7 | 1,794.3 | 1,552.1 | 1,379.2 |

## End-to-end benchmark

The benchmark reports minimum, median, and maximum CPU time over five
samples using the public API and deterministic
benchmark data. Build and run it with

```sh
cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release -DSECP521R1_BENCHMARKS=ON -DBUILD_TESTING=OFF
cmake --build build-bench --parallel
build-bench/bench_api 150
openssl speed -seconds 2 ecdsap521 ecdhp521
```

On the baseline Ryzen 9 8945HS host, GCC 13.3.0 Release builds measured
the following median times. The earlier P-521 build is commit
`1e25fec618c0cb5a212678082069d1fa91e354b2`, linked to the same benchmark
source. OpenSSL 3.0.13 used its own P-521 speed harness and signing mode.

| Operation | Earlier P-521 (µs) | Joint multiplication (µs) | OpenSSL P-521 (µs) |
| --- | ---: | ---: | ---: |
| Key creation | 1,535.8 | 1,528.5 | |
| ECDSA signing | 1,673.7 | 1,672.7 | 236.0 |
| ECDSA verification | 3,272.1 | 1,951.6 | 435.9 |
| Raw ECDH | 1,540.5 | 1,519.9 | 248.8 |

Joint multiplication reduced median verification time by 40% on this host.
The OpenSSL results establish the remaining same-curve performance gap.

### Paired OpenSSL ECDSA benchmark

With `BUILD_TESTING` and `SECP521R1_BENCHMARKS` enabled, build `bench_ecdsa`
and run it with an iteration count. For example, on Linux pin both
implementations to the same CPU.

```sh
cmake --build build --target bench_ecdsa
taskset -c 4 build/bench_ecdsa 500
```

The benchmark uses four reproducible key and SHA-512 digest pairs. Setup
imports the OpenSSL keys, initializes its contexts, and verifies signatures
from each implementation with the other. The seeded and unseeded library
signers must produce the same DER, and both verifiers receive that DER.
Timed signing includes DER output. The library uses deterministic RFC 6979
nonces and produces low-S signatures, while OpenSSL uses randomized nonces.
Both timed verification paths include DER parsing. The timed operation
order rotates over ten samples so all five operations occupy each
position twice. Both paired tools accept `--check` to run the same
cross-library checks without timing. CI uses this mode for its smoke tests.

On the Ryzen 9 8945HS with GCC 13.3.0 Release and OpenSSL 3.0.13, each
sample ran 500 operations. Medians are in microseconds per operation.

| CPU | Library sign | Library blinded sign | OpenSSL EVP sign | Library verify | OpenSSL EVP verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2 | 202 | 205 | 221 | 247 | 431 |
| 4 | 193 | 191 | 217 | 234 | 413 |

## OpenSSL P-521 ECDH target

The variable-base ECDH target is to meet or beat optimized OpenSSL P-521
EVP on the same hardware. Report unblinded and blinded P-521 results
separately and use the blinded result when judging the protected path.
Build the paired benchmark with OpenSSL 3 development headers.

```sh
cmake -S . -B build-ecdh -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DSECP521R1_BENCHMARKS=ON
cmake --build build-ecdh --parallel --target bench_ecdh
build-ecdh/bench_ecdh 350
```

Both implementations derive raw P-521 shared secrets for the same four
private scalars and four peers. The benchmark checks agreement before
timing. OpenSSL imports keys and initializes its EVP derivation contexts
during setup. The libsecp521r1 rows call the public raw ECDH entry points
with parsed peer keys, including the point validation they perform on
each call. Six samples rotate the order of unblinded, blinded, and
OpenSSL EVP operations. The summary reports the median paired time
change against OpenSSL EVP separately for the raw and blinded paths.

On Linux with glibc, `--baseline` compares two P-521 builds and OpenSSL
in the same process. Build the reference from a separate checkout using
the same compiler, Release flags, and field backend.

```sh
cmake -S /path/to/reference-checkout -B build-reference -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON -DBUILD_TESTING=OFF -DSECP521R1_FIELD_BACKEND=wide
cmake --build build-reference --target secp521r1 --parallel
taskset -c 2 build-ecdh/bench_ecdh --baseline "$PWD/build-reference/libsecp521r1.so" --check
taskset -c 2 build-ecdh/bench_ecdh --baseline "$PWD/build-reference/libsecp521r1.so" 450
```

The benchmark loads the reference in an isolated symbol namespace.
Each revision parses the same SEC 1 peer encodings and initializes its
own context from the same seed. Before timing, all four library paths
must match OpenSSL for every fixture. Each operation occupies every
measurement position four times across 20 samples. The summary also
reports the paired time change against the earlier P-521 build.
Each percentage change is the median of the individual percentage
differences, with negative values indicating lower latency. Hosted
Linux shared builds exercise the loader and output checks in CTest.
[Dynamic loader documentation][dlmopen]

### OpenSSL 3.5 LTS comparison

The [OpenSSL 3.5.10 release][openssl-35] was built from
`938b2b47eb2a7c2d12fd0f23aa14b560249883ca` with GCC 13.3.0 using
`-O3` and its optimized P-521 method. To reproduce on Linux x86-64,
build it in a separate directory and link the paired benchmarks against
that installation.

```sh
scratch=$(mktemp -d)
git clone --depth 1 --branch openssl-3.5.10 https://github.com/openssl/openssl.git "$scratch/src"
mkdir "$scratch/build"
(
    cd "$scratch/build"
    "$scratch/src/Configure" linux-x86_64 enable-ec_nistp_64_gcc_128 \
        no-shared no-tests no-docs --prefix="$scratch/install"
    make -j8 build_libs
    make install_dev
)
cmake -S . -B "$scratch/p521" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
    -DSECP521R1_BENCHMARKS=ON -DOPENSSL_ROOT_DIR="$scratch/install" \
    -DOPENSSL_USE_STATIC_LIBS=ON
cmake --build "$scratch/p521" --parallel
ctest --test-dir "$scratch/p521" --output-on-failure
taskset -c 2 "$scratch/p521/bench_ecdh" 700
taskset -c 2 "$scratch/p521/bench_ecdsa" 500
```

At `e664361` the wide build passed all 15 enabled CTest entries linked
against OpenSSL 3.5.10. Each entry below spans two medians on CPU 2 of
the Ryzen 9 8945HS with GCC 13.3.0 Release. ECDH uses six samples of
700 operations per run and ECDSA uses ten samples of 500.

| Operation | libsecp521r1 (µs) | libsecp521r1 blinded (µs) | OpenSSL 3.5.10 EVP (µs) |
| --- | ---: | ---: | ---: |
| ECDH | 212.7–213.9 | 259.2–260.7 | 218.9–221.0 |
| ECDSA sign | 108.4–108.8 | 110.6–110.9 | 191.2–193.8 |
| ECDSA verify | 215.6–216.4 | | 361.6–365.5 |

The system OpenSSL 3.0.13 EVP comparator measured 244.9–246.1 µs for
ECDH when alternated with the 3.5.10 build. The two OpenSSL packages
also differ in compiler flags and linkage. With 3.5.10, raw ECDH was
2–4% faster and blinded ECDH was 17–19% slower than default EVP on this
host. The blinded row includes both scalar and projective blinding.

The isolated benchmark compared the wide build at `a394e59` with
`ac37b91` on the same host. Earlier results for this comparison used
a shared loader namespace, where the reference's raw wrapper resolved
the candidate's ECDH entry point. The table replaces those measurements.
Both revisions used shared Release builds and 20 samples of 450 operations.
Times are medians in microseconds per operation.

| Compiler and core | Raw reference | Raw current | Blinded reference | Blinded current | EVP |
| --- | ---: | ---: | ---: | ---: | ---: |
| GCC 13.3.0, CPU 2 | 201.7 | 200.6 | 246.8 | 244.1 | 219.5 |
| GCC 13.3.0, CPU 4 | 200.9 | 199.2 | 246.3 | 247.8 | 218.9 |
| Clang 18.1.3, CPU 2 | 213.5 | 209.9 | 261.0 | 258.4 | 214.7 |
| Clang 18.1.3, CPU 4 | 214.3 | 210.5 | 261.2 | 257.4 | 214.1 |

The current wide build was 2–9% faster than EVP in the raw runs. With
scalar and projective blinding enabled, it was still 11–20% slower than
EVP. Paired changes between the library revisions ranged from
2.1% faster to effectively flat.

The common-denominator table was compared with `94eea13` using the
same isolated benchmark and 20 samples of 600 derivations on each core.
The ordinary lookup scans two field elements per entry, down from five.
The exceptional lookup also scans the cached three-coordinate double.
Each time below is a median in microseconds per operation. The paired
changes are calculated from the corresponding samples in each run.

| Compiler and core | Raw before | Raw current | Blinded before | Blinded current | EVP | Paired blinded change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GCC 13.3.0, CPU 2 | 200.5 | 194.6 | 247.8 | 239.4 | 220.6 | −3.49% |
| GCC 13.3.0, CPU 4 | 197.2 | 195.5 | 246.2 | 238.4 | 220.3 | −2.21% |
| Clang 18.1.3, CPU 2 | 211.1 | 208.5 | 259.6 | 252.6 | 216.0 | −2.66% |
| Clang 18.1.3, CPU 4 | 220.2 | 219.2 | 270.8 | 267.2 | 226.3 | −0.70% |

With both library blinding mechanisms enabled, derivation remained
8–18% slower than OpenSSL EVP on this host.

### Linux x86-64 assembly

Wide Linux x86-64 builds with GCC or Clang include
[s2n-bignum P-521 routines][s2n-p521]. Point multiplication
dispatch uses a public CPU feature check for BMI2 and ADX.
The field inverse uses baseline x86-64 instructions and 21 blocks of
59 divsteps. The wrapper masks zero to one before calling the routine
and restores the library's zero result afterward. Set
`-DSECP521R1_X86_64_ASM=OFF` for a C-only comparison.

The early windows use assembly doubling and mixed addition. The
public window cutoff described above excludes infinity, equal points,
and opposite points in those additions. The accumulator keeps its
projective scale when adding a term from the affine table. The late
windows retain C addition with constant-time exception handling.
Their assembly doubling substitutes a finite point for an infinity
input and restores infinity with a mask after the five doublings.
Both paths use the same scalar representation and blinding.

See [assembly proof inputs](assembly-proof.md) for the exact upstream HOL
Light theorems, binary identity checks and verified scalar-prefix bounds.

The original point assembly at `766d816` was measured on a Ryzen 9
8945HS with wide Release builds and optimized OpenSSL 3.5.10. The same
source was built with assembly set to `AUTO` and `OFF`. Each isolated
run used 20 samples of 700 derivations. The medians are in microseconds
per derivation.

| Compiler and core | C raw | Assembly raw | C blinded | Assembly blinded | OpenSSL EVP | Paired blinded change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GCC 13.3.0, CPU 2 | 201.0 | 180.8 | 246.9 | 226.9 | 224.5 | −7.53% |
| GCC 13.3.0, CPU 4 | 204.9 | 180.7 | 245.7 | 227.6 | 224.4 | −8.11% |
| Clang 18.1.3, CPU 2 | 216.7 | 184.9 | 263.0 | 230.4 | 226.2 | −12.36% |
| Clang 18.1.3, CPU 4 | 217.4 | 185.5 | 263.7 | 231.1 | 224.4 | −11.66% |

The blinded assembly-backed path remained 1–3% slower than OpenSSL EVP
in these measurements.

Replacing the field inverse was measured against the point-only
assembly at `766d816` with the same OpenSSL 3.5.10 build. Each isolated
run used 20 samples of 850 derivations. The medians are in
microseconds per derivation.

| Compiler and core | Previous blinded | Current raw | Current blinded | OpenSSL EVP | Paired blinded change vs EVP | Paired blinded change vs previous |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GCC 13.3.0, CPU 2 | 230.6 | 177.3 | 223.5 | 229.9 | −2.48% | −3.15% |
| GCC 13.3.0, CPU 4 | 228.0 | 176.4 | 222.7 | 227.8 | −2.17% | −2.12% |
| Clang 18.1.3, CPU 2 | 230.2 | 181.1 | 224.1 | 223.9 | −0.26% | −3.29% |
| Clang 18.1.3, CPU 4 | 232.8 | 176.6 | 223.9 | 226.0 | −0.65% | −2.62% |

On this host the paired comparison put blinded ECDH about 2% ahead of
OpenSSL with GCC and within 1% with Clang. The two Clang CPU 2 latency
medians differ by 0.2 microseconds. The last two columns summarize
the change across paired samples.

On CPU 4, blinded ECDH timing screens used 24,000 samples per seed
with seeds 5011 and 6317. The peak absolute Welch statistics were
1.07 and 2.13 with GCC and 0.82 and 1.57 with Clang. All four were
below the [screening threshold](#statistical-timing). The native
GCC and Clang builds also passed Memcheck.

## Fixed-base multiplication

Key creation and signing use a signed comb with four blocks, six teeth, and
spacing of 22 bits. It covers all 521 scalar bits with seven zero-padding
bits. Let `d = k + (2^528 - 1)/2 mod n`. Summing the signed powers of
`G/2` selected by `d` yields `k*G`. The high tooth selects whether
to negate the table point, so each block stores 32 affine points. The full
17 KiB table is read in the same order for every selection. The complete
mixed-addition formula handles infinity and every selected point using
88 additions and 21 doublings.

The pinned libsecp256k1 uses the same signed-comb identity with configurable
table sizes and context blinding. This table can be regenerated with
`python3 tools/gen-generator-table.py` and is checked byte for byte in CI.
Tests compare every scalar bit position, zero, and `n-1` with OpenSSL.
Memcheck also taints the scalar along the optimized path.

On the same Ryzen 9 8945HS host with GCC 13.3.0 Release builds, the median
of five 150-operation samples changed as follows against
`c355c7019499471cc30dfcda14d1b662db096c58` using the same benchmark.

| Operation | Before fixed-base comb (µs) | With fixed-base comb (µs) |
| --- | ---: | ---: |
| Key creation | 1,517.6 | 316.5 |
| ECDSA signing | 1,670.7 | 458.0 |
| ECDSA verification | 1,914.2 | 1,949.3 |
| Raw ECDH | 1,521.3 | 1,530.8 |

## Wide field arithmetic

The pinned libsecp256k1 selects a wide or portable field implementation
based on the target compiler's integer support. P-521 follows the same
approach. The implementations share encoded values and higher-level
arithmetic. The wide backend holds residues in nine radix-2^58 limbs with
each limb below `2^60`. Intermediate operations distribute carries locally,
and serialization and parity contract to a canonical residue.
Since 2^521 is congruent to 1 modulo the P-521 prime, a product digit or carry
that wraps at bit 522 enters the low limbs multiplied by two. Full carry
propagation folds at bit 521 and maps the modulus to zero. See
[NIST SP 800-186, appendix G.1.4][folding].

[OpenSSL 3.0.13's P-521 implementation][openssl-p521] also keeps overlapping
radix-2^58 limbs and canonicalizes late. Here multiplication builds
128-bit columns and splits each into three short digits independently.
Addition, subtraction and small shifts distribute carries one digit at a
time to restore the limb bound. Subtraction adds `16p` limbwise to avoid
underflow. The final contraction has two fixed carry passes and a low-limb
correction. It reuses the volatile mask reload so Clang keeps the modulus
mapping branchless in release builds. CI verifies the column and table
generators. Tests compare the backends through bytes, check arithmetic at
the maximum allowed limb, and cover `(p-2^29)^2`, whose residue is the
wide-limb boundary at `2^58`.

Wide zero testing uses the redundant limbs directly. With radix `B = 2^58`,
an input representing zero equals `k×p` as an integer for some `k < B`.
Its low digit determines `k` because `p ≡ −1 (mod B)`. A single carry pass
checks `a+k = k×2^521` by testing the low 521 bits and the remaining
carry. The tests cover all multiples from `p` through `8p` and both
neighbors of each multiple. GCC and Clang Memcheck exercise the test on
secret inputs through field arithmetic and ECDH.

With the paired benchmark on CPU 2, two alternating runs per build of six
500-operation samples, raw ECDH medians moved from 234–235 µs at `6ed0f90`
to 226–229 µs. Blinded medians moved from 281–294 µs to 274–277 µs.
OpenSSL EVP measured 252–255 µs in the runs with direct zero testing.

Temporary secret buffers use the [pinned libsecp256k1 erasure
technique](https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/src/util.h#L235-L256)
on GCC and Clang. The compiler can use wide stores for `memset`, while an
opaque compiler barrier observes the cleared memory through its pointer.
Other compilers use volatile byte stores. An unaligned 94-byte scratch
wipe survived GCC 13.3.0 link-time optimization and Clang 18 Release
compilation even though the C caller never read the buffer again.

On the same host and core, two alternating runs per build of six
500-operation samples measured raw medians of 222.5–225.2 µs at
`17391b5` and 216.4–218.6 µs with the new wipe. Blinded medians moved
from 266.4–273.6 µs to 263.0–264.4 µs. OpenSSL EVP measured
244.2–244.7 µs in the runs with the new wipe.

Keeping the odd-multiple table in Jacobian coordinates reduced the best
of the two run medians from 218.4 to 216.3 µs raw and from 263.4 to
258.6 µs blinded at `f718964` and with the new precomputation,
respectively. These runs used the same host and core and six samples of
700 operations per run. The full run-median ranges overlapped
(218.4–220.3 to 216.3–220.7 µs raw and 263.4–265.1 to 258.6–264.4 µs
blinded). OpenSSL EVP measured 250.5–254.7 µs in the new runs.

The paired ECDH benchmark on the Ryzen 9 8945HS with GCC 13.3.0 Release
measured wide raw ECDH medians of 1,255–1,271 µs at `528291e` and
978–986 µs after generating the columns and shortening the carry fold at
`2104253`. Blinded ECDH moved from
1,549–1,553 µs to 1,199–1,213 µs. OpenSSL EVP medians across those
four runs were 260–267 µs. All runs used CPU 2 and 350 operations per sample.

Retaining radix-2^58 limbs through intermediate operations reduced wide raw
medians from 573–574 µs at `5cf84a9` to 403–415 µs. Blinded medians decreased
from 697–701 µs to 493–501 µs. OpenSSL EVP measured 268 µs in the new
runs. The same host, compiler, core, and paired inputs were used for two
alternating runs per build with six 500-operation samples per run.

Wide field tests compare boundary cases and generated operands directly
with the portable implementation and OpenSSL. CI runs the full suite,
Memcheck, sanitizers, and coverage for both backends.

The following are CPU-time medians in microseconds from five 150-iteration
samples with `bench_api 150` on a Ryzen 9 8945HS, using CMake Release builds.
Compare the backends within each compiler. GCC 13.3.0 linked statically
and Clang 18 linked dynamically.

| Operation | GCC portable | GCC wide | Clang portable | Clang wide |
| --- | ---: | ---: | ---: | ---: |
| Key creation | 321.8 | 243.1 | 308.9 | 217.5 |
| ECDSA signing | 457.2 | 387.2 | 472.1 | 382.8 |
| ECDSA verification | 1,965.5 | 1,487.0 | 1,746.2 | 1,286.7 |
| Raw ECDH | 1,531.9 | 1,134.9 | 1,384.2 | 972.4 |

## Sanitizer fuzz tests

The pinned libsecp256k1 runs embedded Wycheproof cases against its public
encoding APIs. P-521 runs its own pinned Wycheproof cases and also uses
the public-key and signature encodings from those fixtures as libFuzzer seeds.
The target checks byte-for-byte round trips for accepted SEC 1 public keys
and DER and compact ECDSA signatures. It also checks conversion between
formats and that normalizing an already normalized signature is idempotent.
The Clang sanitizer jobs each run 12,000 inputs with a fixed seed, one
job per field backend. AddressSanitizer and UndefinedBehaviorSanitizer
instrument the library and the harness. The corpus also includes the
x coordinates of SEC 1 points to exercise x-only parsing and conversion.

The operations fuzzer starts with valid, zero, and out-of-range scalar
fixtures. It checks ECDH agreement between peers and agreement between
the raw and callback APIs. It checks deterministic and callback-based
signatures by verification and public-key recovery, with short, long,
and empty digests. It also compares public x-only tweaks against keypair
tweaks. The harness exercises both seeded and context-free operations and
checks output clearing on failure, including an ECDH callback that writes
before aborting. The same two sanitizer jobs each run 1,200 inputs with a
fixed seed for this target.

Debug sanitizer builds use Clang's `-O1` so the operation checks can
exercise scalar multiplication within a short CI run.

## Full public-key ordering

Full public-key comparison and sorting follow the compressed SEC 1 byte
order specified by [libsecp256k1][upstream-pubkey-order]. An even Y prefix
sorts before an odd Y prefix, then the X coordinates sort in big-endian
order. Comparison orders null and invalid keys before valid keys. Sorting
validates every key before moving any pointers, so it reports a malformed
member without rearranging the input. The in-place heapsort uses constant
auxiliary storage. OpenSSL-generated compressed encodings serve as the
ordering oracle, including opposite Y parities and duplicate keys.

## X-only public keys and keypairs

The 66-byte P-521 x-only encoding is the x coordinate of the SEC 1
compressed point with prefix `0x02`. Parsing applies the same field and
curve checks as compressed SEC 1 input. Conversion maps either parity to the
even-y representative and returns the original parity separately. Adding
`t*G` to the representative returns a full point. The corresponding
check compares both its serialized x coordinate and its y parity.

Keypair tweaking selects `d` or `n-d` using the original public point's
parity, adds the tweak modulo `n`, and derives the updated full point
from the new scalar. This agrees with public x-only tweaking. The
secret path uses scalar selection and supports the same caller-seeded
generator blinding as ordinary public-key creation. Memcheck taints the
secret, tweak, and context seed. Differential tests compare against OpenSSL
for both input parities, zero and boundary tweaks, key extraction, and
failure at infinity.

The format is specific to P-521. Applications should identify the curve
when exchanging it. Apply protocol-specific transcript and domain separation
rules when using additive tweaks as part of a commitment.

## Exhaustive group-law tests

The pinned libsecp256k1 compiles its exhaustive suite with alternate curve
parameters over its normal field. P-521's `secp521r1.group_exhaustive`
test compiles the production point implementation over the normal P-521
field with a generator of order seven and `a = -3`. Its alternate
coefficient and generator come from [Kubert's order-seven family][kubert]
at `t = 3`. OpenSSL constructs the reference subgroup by independent point
addition and verifies that the generator first reaches infinity at seven.

The test covers all ordered pairs with four projective scales per input,
both output aliases, doubling, negation, mixed addition, and finite SEC 1
encoding. It also covers every combination of base and multiplier for
variable-base multiplication, with and without blinding, and all 343
combinations of base and multipliers for joint multiplication. All seven
scalars are exercised with a four-bit, test-only fixed-base comb. The
scalar layer still uses the P-521 order. The test chooses a blinding
factor divisible by seven so the extra multiple of the P-521 order
vanishes in the test subgroup. The production-curve tests cover the
real generator table, scalar arithmetic, and ECDSA.

CI regenerates the test curve and comb with
`python3 tools/gen-generator-table.py --exhaustive` and compares the
resulting file byte for byte.

## Native build matrix

The pinned libsecp256k1 CI includes native Linux ARM64, Apple Silicon,
and Windows MSVC builds. The P-521 workflow uses the same CMake and
CTest entry points on Linux x86-64, Linux ARM64, Apple Silicon, and
Windows x64. Linux ARM64 runs GCC and Memcheck with both field backends.
Apple Clang tests the wide backend in a shared build. MSVC tests static
and shared builds with automatic selection of the portable backend.
Linux x86-64 wide release jobs exercise the default assembly-enabled
build. The sanitizer and coverage jobs instrument the C code.

Linux i686 tests the portable backend with GCC `-m32`, assembly disabled,
and 32-bit OpenSSL. This job and both Linux x86-64 GCC release jobs run
`bash tools/report-stack-usage.sh build BACKEND` after building with
`-fstack-usage`. The check rejects unbounded frames and enforces a limit
on each production C function, including compiler-generated variants.

The [GCC 13.3 Release measurements](https://github.com/earonesty/libsecp521r1/actions/runs/50716274722)
used `-Werror -fstack-usage -O3 -DNDEBUG` with `-m32` added on i686.
`point_mul_encoded` had the largest frame in each build. The limits
reserve 128 bytes for compiler variation and round up to 256-byte boundaries.

| Target | Backend | Peak (bytes) | Limit (bytes) |
| --- | --- | ---: | ---: |
| i686 | portable | 7008 | 7168 |
| x86-64 | portable | 7120 | 7424 |
| x86-64 | wide with assembly | 10528 | 10752 |

For a target's stack budget, sum the frames live along each call chain,
including assembly routines, callbacks and the application caller.

Linux setup uses the runner's Ubuntu mirror first. If an index refresh
or package download fails or takes more than two minutes, it retries
through the Ubuntu archive for that runner's architecture with the
same suites and signing key. Installation starts after the download
completes so the network deadline cannot interrupt dpkg.

The pinned libsecp256k1 [example suite][upstream-examples] includes ECDH and
ECDSA. P-521's corresponding examples exercise compressed key exchange,
raw ECDH against a known answer, and DER ECDSA with a changed-digest
rejection. Release jobs compile and run them alongside the public-key
encoding example as C and C++11 consumers of the installed CMake package.
Linux and macOS also run all three with the installed pkg-config module.
Shared jobs compare their export tables with the public header.

## ECDSA signing retries

The pinned libsecp256k1 tests inject invalid nonce candidates and compare
the final signature with a direct run on the first accepted candidate.
The P-521 test follows that pattern and also forces a valid nonce that
produces zero `s`. It uses digest 1 and private scalar
`-x(G)^(-1) mod n`, so that signing with nonce 1 gives zero `s`.
The final candidate signs successfully after zero, an oversized integer,
the order, the order plus one, and the zero-`s` candidate. The test checks
the signature against a direct run and checks verification, recovery,
and the recovery ID on the randomized-context path.

The retry test drives the public nonce callback through the linked
library. It also checks aborts, exhausting the attempt limit, the reduced
callback message, and output clearing for invalid private keys. Memcheck
marks rejected and accepted nonce candidates and private keys secret.

## Production coverage

The GCC coverage gate requires both outcomes of every instrumented branch
and execution of every instrumented line in the production objects. The
check also fails when counter files are missing. CI applies it to both
C-only field backends and to the wide build with assembly enabled.

```sh
CFLAGS=--coverage cmake -S . -B build-coverage -DCMAKE_BUILD_TYPE=Debug \
    -DSECP521R1_FIELD_BACKEND=wide -DSECP521R1_X86_64_ASM=OFF
cmake --build build-coverage --parallel
ctest --test-dir build-coverage --output-on-failure
python3 tools/check-coverage.py build-coverage
```

Use a fresh build directory for each run when comparing coverage, since
GCC accumulates counters across test runs. On GCC 13.3.0 the wide build
exercised 1,885 instrumented lines and 641 branch outcomes, and the
portable build exercised 1,933 lines and 601 branch outcomes.

The assembly-enabled build accumulates coverage from the ordinary
CTest suite and additional group tests under QEMU user-mode
emulation. The CPU profiles expose both BMI2 and ADX, omit each
feature independently, and omit CPUID leaf 7 entirely. These runs
exercise the accelerated path and the C point fallback in one binary.
The gate counted 2,007 instrumented C lines and 677 branch outcomes
with GCC 13.3.0. The assembly routines are checked by differential
tests and Memcheck. GCC coverage measures their C callers.

## Context blinding

Caller-owned preallocated contexts implement seeded blinding for key
creation, signing, and ECDH. Obtain the required size and alignment with
`secp521r1_context_preallocated_size` and
`secp521r1_context_preallocated_alignment`, and initialize storage with
`secp521r1_context_preallocated_create`. Call
`secp521r1_context_randomize` with 32 unpredictable bytes from the
application's cryptographic RNG, and refresh the context with a fresh seed
as appropriate for the application's threat model. Destruction clears the
context. Passing a null seed resets it to the unrandomized state. Context
mutation requires exclusive access. Multiple operations can read a
randomized context concurrently.

Like [libsecp256k1][upstream-preallocated-clone], the preallocated clone
copies the context into caller-owned storage. The P-521 API uses the same
capacity and alignment for creation and cloning, and rejects overlapping
storage. The copy initially holds the same masks as its source. It can be
used after the source is destroyed and reseeded independently. Tests
exercise context destruction and key operations on both copies, and
Memcheck exercises cloning with a tainted seed.

HMAC-SHA-512 derives independently labeled scalar and projective masks
and a 128-bit ECDH multiplier. Like the upstream generator path, fixed-base
operations offset the scalar, evaluate the adjusted multiplication, and
cancel the offset with a stored correction point. The starting projective
representation is rescaled during the comb. ECDH also rescales the
validated peer point and adds a random multiple of the group order to the
private scalar. This preserves the result because P-521 has cofactor one.

Unseeded and context-free APIs retain the fixed-pattern multiplication
paths. The randomized paths add masking for these operations. Memcheck
covers tainted seeds and private keys, and integration tests verify that
outputs match across contexts, reseeding, resets, and context-free calls.

## Statistical timing

Build a Release collector and run it on a quiet machine with fixed CPU
affinity where available. The example uses Linux `taskset` and assumes
CPU 2 is available. On macOS and Windows run the same Python command without
the affinity wrapper. With a multi-configuration generator, add
`--config Release` to the build command and use the collector in the Release
subdirectory.

```sh
cmake -S . -B build-timing -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DSECP521R1_TIMING_TESTS=ON
cmake --build build-timing --parallel
taskset -c 2 python3 tools/check-timing.py run build-timing/timing_samples ecdh --blinded --samples 20000 --seed 521 --output ecdh-blinded.csv
python3 tools/check-timing.py analyze ecdh-blinded.csv
```

The collector shuffles balanced classes, a fixed valid secret scalar and
independently generated synthetic scalars. It discards 64 warm-up
measurements. Keypair setup, key generation for the input classes,
validation, and trace I/O occur outside the timed interval. The collector
supports `keygen`, `sign`, `sign-nonce`, `ecdh`, `ecdh-derive`, and
`keypair-tweak` with an unblinded or a consistently seeded blinded context.
The `sign-nonce` collector prepares the synthetic nonce alongside the key
outside the timed interval and copies it into the callback output during
signing. The trace records the backend, compiler, build configuration,
seed, clock, and tick frequency.

The runner uses [fixed-versus-random Welch tests][dudect] on all measurements
and on class-independent pooled limits at the 99th, 95th, and 90th
percentiles. A synthetic control runs first to check that the setup can
distinguish deliberately different workloads. The runner reports an
absolute t-statistic of at least five as a signal for investigation
and exits with status 1. A result below the threshold exits with status 0.
Setup, trace and calibration errors exit with status 2.

Record the processor, toolchain flags, core affinity, operation, context
mode, seed, sample count and raw trace when comparing runs. Repeat under
controlled conditions and use multiple seeds. The result applies to those
measurements, and the synthetic control checks detection of a large
timing difference. Hosted CI exercises the collector and deterministic
statistics, where scheduling and hardware noise can vary between runs.
Power and electromagnetic measurements remain pending.

An initial screen at `da4b8bd` used two Linux Release builds on one
Ryzen 9 8945HS, GCC 13.3 on CPU 2 with the wide backend and Clang 18.1
on CPU 4 with the portable backend. The builds ran concurrently,
with seed 521 and 20,000 samples per operation and context mode.
The positive controls all exceeded the threshold. The operation
traces yielded the following peak absolute t-statistics.

| Operation | GCC wide unblinded | GCC wide blinded | Clang portable unblinded | Clang portable blinded |
| --- | ---: | ---: | ---: | ---: |
| Key creation | 1.05 | 0.62 | 1.06 | 0.59 |
| ECDSA signing | 2.16 | 1.15 | 1.05 | 2.15 |
| Raw ECDH | 1.15 | 2.20 | 1.06 | 1.25 |
| Keypair tweak | 1.49 | 0.48 | 0.88 | 1.02 |

A second GCC wide screen at `9922c7c` used CPU 2, seed 602, and 20,000
samples per operation and context mode. All eight operation traces were
below the threshold, with a maximum absolute t-statistic of 1.70.
The positive controls all reached the threshold.

After the variable-base changes, GCC wide ECDH screens on the same host
and core used 20,000 samples in each context mode. The peak absolute
t-statistics were 0.85 unblinded and 0.62 blinded for Jacobian windows
(seed 713), 1.48 and 1.78 for independent reduction (seed 823), and
1.07 and 1.58 after combining the fold and packing (seed 947). All
positive controls exceeded the screening threshold. The wide-radix
build at `80f0fcf` screened at 0.74 and 0.70 (seed 1147), and keeping the
accumulator in Jacobian coordinates screened at 2.15 and 1.60 (seed 1253).
The fused doubling operations screened at 1.62 and 0.70 (seed 1353).
The subsequent inlining screened at 1.09 and 1.26 (seed 1453).
The refined doubling path screened at 1.31 and 0.54 (seed 1553).
The table scan screened at 1.36 and 1.41 (seed 1653).
After sharing the formula with the public accumulator, the wide ECDH
screen on CPU 4 returned 0.39 and 1.96 (seed 1753).
The wide inversion change screened on CPU 2 at 2.01 unblinded and 1.32
blinded for ECDH, and 1.75 unblinded and 1.81 blinded for signing
(seed 1953, 20,000 samples each). The positive controls exceeded the
screening threshold.
The portable inversion change screened on CPU 2 at 0.96 unblinded and
0.94 blinded for ECDH, and 1.81 unblinded and 0.98 blinded for signing
(seed 2053, 20,000 samples each). Both backends were built with GCC 13.3.0.
Direct wide zero testing screened at 1.45 unblinded and 1.34 blinded
for ECDH on CPU 2 (seed 2153, 20,000 samples each).
The wide field split screened at 1.01 unblinded and 1.40 blinded for
ECDH on CPU 2 (GCC 13.3.0, seed 3053, 20,000 samples each).
The shared signer screened at 0.83 unblinded and 1.13 blinded with
the default nonce source, and at 1.15 unblinded and 1.27 blinded with
the nonce callback (GCC 13.3.0, CPU 2, seed 3153, 20,000 samples each).
The common-denominator table screened at 0.73 unblinded and 1.82
blinded for ECDH (GCC 13.3.0, CPU 2, seed 3253, 20,000 samples each).

[upstream]: https://github.com/bitcoin-core/secp256k1/tree/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d
[upstream-pubkey-order]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/include/secp256k1.h#L493-L520
[upstream-ecdh]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/include/secp256k1_ecdh.h
[upstream-odd-table]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/src/ecmult_impl.h#L73-L110
[upstream-ecmult-const]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/src/tests.c#L4934-L4941
[upstream-examples]: https://github.com/bitcoin-core/secp256k1/tree/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/examples
[openssl-35]: https://github.com/openssl/openssl/releases/tag/openssl-3.5.10
[dlmopen]: https://man7.org/linux/man-pages/man3/dlopen.3.html
[upstream-nonce]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/include/secp256k1.h#L682-L712
[upstream-preallocated-clone]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/include/secp256k1_preallocated.h#L70-L103
[modinv64]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/src/modinv64_impl.h
[modinv32]: https://github.com/bitcoin-core/secp256k1/blob/6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d/src/modinv32_impl.h
[safegcd]: https://troll.iis.sinica.edu.tw/by-publ/recent/safegcd.pdf#page=27
[openssl-p521]: https://github.com/openssl/openssl/blob/openssl-3.0.13/crypto/ec/ecp_nistp521.c
[s2n-p521]: https://github.com/awslabs/s2n-bignum/tree/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0/x86/p521
[jacobian-double]: https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#doubling-dbl-2001-b
[jacobian-add]: https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html#addition-add-1998-cmo-2
[bip340]: https://bips.dev/340/
[bip327]: https://bips.dev/327/
[bip324]: https://bips.dev/324/#elligatorswift-encoding-of-curve-x-coordinates
[bip352]: https://bips.dev/352/
[kubert]: https://personal.math.ubc.ca/~bennett/torsineq.pdf#page=3
[dudect]: https://eprint.iacr.org/2016/1123
[curve]: https://csrc.nist.gov/pubs/sp/800/186/final
[folding]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf#page=65
[ecdsa]: https://csrc.nist.gov/pubs/fips/186-5/final
[hac]: https://cacr.uwaterloo.ca/hac/about/chap14.pdf
[rcb]: https://www.microsoft.com/en-us/research/wp-content/uploads/2016/06/complete-2.pdf
[sec1]: https://www.secg.org/sec1-v2.pdf
[key-agreement]: https://csrc.nist.gov/pubs/sp/800/56/a/r3/final
[wycheproof]: ../tests/vectors/README.md
[rfc6979]: https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.7
[rfc6979-variants]: https://www.rfc-editor.org/rfc/rfc6979.html#section-3.6
[rfc4231]: https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2
[rfc3279]: https://www.rfc-editor.org/rfc/rfc3279.html#section-2.2.3
