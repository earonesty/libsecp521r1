# P-521 assembly proof inputs

Linux x86-64 wide builds incorporate three routines from
[s2n-bignum at aa59eba476b9f08fd1f09b6db5ede656f2f48eb0](https://github.com/awslabs/s2n-bignum/tree/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0).
The upstream System V ABI HOL Light functional-correctness theorems and their
full machine-code literals are pinned below. The literals include ENDBR64.

| Library symbol | Exact upstream theorem | Code length |
| --- | --- | ---: |
| `secp521r1_x86_inverse` | [`BIGNUM_INV_P521_SUBROUTINE_CORRECT`](https://github.com/awslabs/s2n-bignum/blob/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0/x86/proofs/bignum_inv_p521.ml#L4494) | 7,146 |
| `secp521r1_x86_jdouble` | [`P521_JDOUBLE_SUBROUTINE_CORRECT`](https://github.com/awslabs/s2n-bignum/blob/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0/x86/proofs/p521_jdouble.ml#L6542) | 15,857 |
| `secp521r1_x86_jmixadd` | [`P521_JMIXADD_SUBROUTINE_CORRECT`](https://github.com/awslabs/s2n-bignum/blob/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0/x86/proofs/p521_jmixadd.ml#L7452) | 22,853 |

## Reproducing the binary checks

With Python 3, pyelftools and GNU binutils installed, build and check an
unstripped library. On Debian or Ubuntu, `python3-pyelftools` provides the ELF
reader for the system Python.

```sh
cmake -S . -B build-proof -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
  -DSECP521R1_FIELD_BACKEND=wide -DSECP521R1_X86_64_ASM=ON
cmake --build build-proof --parallel
python3 tools/check-assembly-proof.py build-proof/libsecp521r1.a
```

Use `-DBUILD_SHARED_LIBS=ON` to check the linked `libsecp521r1.so`. The
[Assembly proof inputs workflow](https://github.com/earonesty/libsecp521r1/actions/workflows/assembly-proof.yml)
checks both GCC and Clang static and shared Release builds.

The checker verifies the x86-64 little-endian ELF format, unique defined
function symbols, executable section bounds and lengths, and executable load
segment mapping in the shared library. It compares SHA-256
digests of the machine-code bytes from the library against those of the pinned
HOL `define_assert_from_elf` literals. The static archive check examines the
actual archived object members. The shared check examines the final linked
function bodies before stripping. The sections containing native code must
have no relocations. For shared libraries the checker reads the relocation
tables identified by the ELF dynamic segment, verifies its file-to-memory
mapping and each relocation table's full file-backed range, and rejects writes overlapping
those sections, including writes starting before the section, using the fixed
widths in the
[AMD64 ABI relocation table](https://raw.githubusercontent.com/wiki/hjl-tools/x86-psabi/x86-64-psABI-1.0.pdf).
Duplicate dynamic relocation metadata tags and unsupported relocation types,
including COPY, are rejected. The
relocation of a frame-unwind table in a relocatable object is allowed since
it leaves the function bytes intact. The proof check accepts
the full ENDBR64-bearing code only.

To independently check the cached digests, fetch the original proof sources
at the pinned commit and supply their directory:

```sh
mkdir -p build-proof/upstream
revision=aa59eba476b9f08fd1f09b6db5ede656f2f48eb0
for routine in bignum_inv_p521 p521_jdouble p521_jmixadd; do
  curl -fL "https://raw.githubusercontent.com/awslabs/s2n-bignum/$revision/x86/proofs/$routine.ml" \
    -o "build-proof/upstream/$routine.ml"
done
python3 tools/check-assembly-proof.py build-proof/libsecp521r1.a \
  --proof-dir build-proof/upstream
```

This additionally checks the proof files' hashes, asserted byte literals and
the presence of the named System V ABI theorems. The routine correctness
results are established by upstream HOL Light proof scripts. The input is a
valid linker-produced ELF artifact from a supported build. Replaying HOL Light,
validating arbitrary malformed ELF files, and certifying the C compiler, linker
and dynamic loader are outside the scope of this check.

## Upstream proof replay evidence

The pinned s2n-bignum commit has Git tree
`6bcd0fd91a9d655267b53bd2b71623f2ca30a821`. The upstream
[x86 proof job from run 48480778633](https://github.com/awslabs/s2n-bignum/actions/runs/48480778633/job/148927546782)
successfully executed its full set of HOL Light proofs on merge commit
`f9c4cc456ef9cd026ee89ebffd91e80a043830ea`, whose Git tree is identical
to the pinned commit. The job's
[proof timing artifact](https://github.com/awslabs/s2n-bignum/actions/runs/48480778633/artifacts/16377712219)
records `proof_success=true`, with status `ok` for all 351 x86 targets.
The three vendored routines have successful entries.

| Target | Proof elapsed seconds |
| --- | ---: |
| `p521/bignum_inv_p521.correct` | 1,106.1 |
| `p521/p521_jdouble.correct` | 1,942.1 |
| `p521/p521_jmixadd.correct` | 1,884.8 |

The artifact records HOL Light commit
`a4e3638841f84c246c7fd58f092f1f2734a0514d`, OCaml 5.5.2,
camlp5 8.05.03 and Ubuntu 22.04.5 on x86-64. The `timing.json`
SHA-256 is
`29787d9ac00e1cfaa3e975ecab58bd9f71ca775bd3029dfeb1ed18186b132c4a`.
GitHub records the artifact archive SHA-256 as
`e0ae3d4ea15976cc3b5c2f802b2c0bdadb8e09a4014cbaecee769af7779f9d52`.
The timing artifact was retrieved while available. Its GitHub retention
expires in March 2027.

To reproduce selected upstream proof targets locally, use the upstream
pinned [HOL Light setup script](https://github.com/awslabs/s2n-bignum/blob/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0/tools/setup-hol-light.sh).
On Linux x86-64 with initialized opam and the
[upstream build dependencies](https://github.com/awslabs/s2n-bignum/blob/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0/.github/actions/setup-hol-light/action.yml)
installed, run the following in a new checkout.

```sh
git clone https://github.com/awslabs/s2n-bignum.git
cd s2n-bignum
git checkout --detach aa59eba476b9f08fd1f09b6db5ede656f2f48eb0
test "$(git rev-parse 'HEAD^{tree}')" = 6bcd0fd91a9d655267b53bd2b71623f2ca30a821
bash tools/setup-hol-light.sh "$PWD/hol-light"
test "$(git -C hol-light rev-parse HEAD)" = a4e3638841f84c246c7fd58f092f1f2734a0514d
make -C x86 fork-proofs HOLDIR="$PWD/hol-light" BUILD_JOBS=4 PROOF_JOBS=3 \
  PROOF_OUTPUT="$PWD/proof-logs" \
  PROOFS="p521/bignum_inv_p521 p521/p521_jdouble p521/p521_jmixadd"
```

The upstream runner prepares the native proof inputs, executes the selected
proofs, checks the proof axioms and writes successful `.correct` logs to
`proof-logs/x86/p521/`. The command can take substantial time and memory.

A local replay on December 19, 2026 succeeded for all three selected
targets in an Ubuntu 24.04 container using OCaml 5.5.2 and camlp5
8.05.03. Both the s2n-bignum commit
`aa59eba476b9f08fd1f09b6db5ede656f2f48eb0` and the HOL Light commit
`a4e3638841f84c246c7fd58f092f1f2734a0514d` were verified before replay.
The recorded proof times for inversion, doubling and mixed addition
were 513.5, 768.6 and 757.8 seconds, respectively.

The published upstream same-tree result provides replay evidence for the
upstream proof scripts. The local library check independently verifies its
assembled machine-code bytes against their pinned theorem inputs.

## Wrapper obligations

The upstream subroutine theorems permit in-place output/input use because they
require separation from code and the specified stack footprint and allow input
and output to overlap. Inversion uses nine little-endian
64-bit words and permits all integer inputs, including multiples of the prime.
The library exports canonical residues and substitutes one for zero, then
masks the output back to zero. Doubling takes a 27-word Jacobian triple.
Mixed addition takes a 27-word Jacobian triple and an 18-word affine pair.
The curve representation predicates require valid reduced coordinates, and
mixed addition requires unequal represented points. The C wrappers ensure
nonzero-Z doubling inputs and use incomplete mixed addition only in finite
prefixes of the variable-base scalar schedule. CPU dispatch for the point
routines checks BMI2 and ADX.

The `secp521r1.native_preconditions` CTest entry checks the scalar-prefix
bound using the production recoder, window width and cutoff. For each encoding
length it exhaustively enumerates the possible inputs to each unchecked
signed digit, including the truncated first window. It propagates
minimum/maximum prefix coefficients using arbitrary-precision integers and
the independent OpenSSL P-521 group order. Before each incomplete addition,
the possible doubled coefficients are positive multiples of 32 and lie
strictly between 31 and `n - 31`, so they can be neither equal nor opposite
to any signed odd digit modulo `n`. The bound applies to every 521-bit
encoding and every 649-bit encoding (including `a + b*n` for canonical
`a` and 128-bit `b`), assuming a finite order-`n` base and a valid
odd-multiple table. This test can run on either field backend.

The test also exhausts the two-byte window reader and feasible digit
values at every row, checks the signed-digit reconstruction weights,
and compares the actual odd-multiple table and cached doubles with
OpenSSL under different projective scales. Native word conversions
are checked for canonicality and round-trip agreement.

The x86-64 `secp521r1.native_guards` test also intercepts the actual
assembly call from the compiled field inverse. It checks that the
zero input arrives as nine words representing one, that the sampled
nonzero inputs arrive unchanged, and that the assembly receives exactly
aliased input and output pointers. The test checks both in-place and
separate C outputs against OpenSSL, including the zero output mask.

```sh
cmake -S . -B build-check -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build-check --target test_native_preconditions
ctest --test-dir build-check -R secp521r1.native_preconditions --output-on-failure
```

## C wrapper checks

With CBMC 6.11.0 on Linux x86-64, run `bash tools/check-native-wrappers.sh`
from the repository root. The assembly workflow pins the Ubuntu package and
its SHA-256. The [wrapper harnesses](../tests/native_wrappers.c) check the production
wide C sources with loop unwinding assertions, pointer checks and array
bounds checks. An independent 576-bit integer sum models the radix-2^58
input. The checks cover the following contracts.

- `check_pack` compares the nine native words with the canonical residue
  and checks zero detection for every input with each limb below 2^60.
- `check_inverse` checks the in-place nine-word call, substitution of one
  for every representation of zero, output masking and exact unpacking
  with either separate or aliased field objects.
- `check_double` checks the 27-word X, Y, Z layout and in-place arguments
  at all five calls. For an accumulator with zero Z the first call
  receives the supplied finite point and the wrapper restores (1,1,0).
  Otherwise it returns the last unpacked result. The harness assumes the
  substitute has nonzero Z and each doubling returns canonical coordinates
  with nonzero Z, as required for a finite point of odd order.
- `check_select` checks all 16 indices and both signs over arbitrary
  18-word table entries. Negation flips the low 521 bits of Y, computing
  p - Y when the caller supplies a canonical nonzero Y.

The assembly stubs accept arbitrary outputs satisfying these representation
contracts. They check the C caller's inputs independently of the upstream
functional theorems. Point membership, table construction and preservation
of the input limb bounds by callers remain assumptions.

The [prefix harness](../tests/native_prefix.c) unwinds the complete
`jacobian_native_prefix` for arbitrary 66-byte and 82-byte encodings using
the production cutoff. Both schedules execute 103 mixed additions, each
preceded by five doublings. Each call uses the same pointer for its 27-word
readable input and writable output. The 18-word readable affine input
occupies a separate C object. CBMC checks these extents and alias rules
at every call. The harness abstracts field results by arbitrary data and
assumes that assembly calls return normally without changing caller
control state. The loop's memory and schedule checks are independent of
the mathematical validity of the selected points.

## Encoder, digit and table contracts

With the same CBMC version as the wrappers, run
`bash tools/check-native-callers.sh`. These checks use production C with
loop unwinding assertions. The [encoder harness](../tests/native_encoding.c)
checks that both scalar kernels produce at most one significant bit in the
first byte of the 66-byte and 82-byte encodings. It permits arbitrary input
limbs and blinding bytes. This establishes the length premise used by the
[digit harness](../tests/native_digits.c). Correct conversion from the
Montgomery domain is a separate arithmetic obligation.

For either length, write `k` for the unsigned big-endian input. The
recoder check unwinds every row. The first row starts from zero. At each
following row `r`, the induction hypothesis is the prefix `k >> (5*r)`
with bit zero set. Using the C digit index and negate flag, the next
coefficient must equal `(k >> (5*(r-1))) | 1`. The last row and the
parity correction recover `k`. The 672-bit reference leaves room for
every intermediate. At every incomplete-add row the five doublings
produce a positive coefficient divisible by 32. It exceeds the digit
magnitude, and their sum is strictly below the order read from the C
limbs. For a finite base of that order the two operands therefore differ
even up to sign. The coefficient check assumes the point operations
implement their group contracts.

The [affine preparation harness](../tests/native_prepare.c) checks each
of the 16 table rows. The C routine must multiply the matching X by the
squared inverse Z and the matching Y by the cubed inverse Z. It must pack
the two field exports in the corresponding 18-word row with zero extension
at each top word. Field operations and exports return arbitrary values in
this check. The packing harness separately checks canonical residues.

The [first-entry check](../tests/native_wrappers.c) supplies arbitrary
coordinates at the selected index, a nonzero shared Z, and arbitrary data
at all other indices. For any selected Y with nonzero residue, the actual
table scan, sign adjustment and point packing must deliver canonical
`(X, ±Y, Z)` to the initial doubling. X, Y and Z each use the same
redundant limb bounds as the packing contract. This check assumes the
shared-Z table contract. It does not establish point membership.

## Verification scope and remaining work

The ELF check connects the exact native code bytes to the upstream theorem
inputs under the named ABI. The integer interval check establishes the range
obligation for the production incomplete-add cutoff, conditional on the
encoding, finite base and table invariants above. Existing differential,
dispatch, sanitizer and timing checks remain important.

The [arithmetic model checks](arithmetic-bounds.md) check the C field
kernel algebra and range obligations, scalar Montgomery and blinded encoding
schedules, and conditional polynomial correctness of the coordinate and
odd-table formulas.

A complete end-to-end machine-checked argument still needs preservation
of the mixed-add point invariants, separation from native stack and code at the machine
level, and a formal C-semantics refinement proof of the arithmetic and
group models, including caller preservation of representation and blinding
invariants. Side-channel testing and modifications by a final consumer's
linker remain separate evidence requirements.
