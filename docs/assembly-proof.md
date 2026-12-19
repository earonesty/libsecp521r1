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

```sh
cmake -S . -B build-check -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build-check --target test_native_preconditions
ctest --test-dir build-check -R secp521r1.native_preconditions --output-on-failure
```

## Verification scope and remaining work

The ELF check connects the exact native code bytes to the upstream theorem
inputs under the named ABI. The integer interval check establishes the range
obligation for the production incomplete-add cutoff, conditional on the
encoding, finite base and table invariants above. Existing differential,
dispatch, sanitizer and timing checks remain important.

The [arithmetic model checks](arithmetic-bounds.md) check the C field
kernel algebra and range obligations and the scalar Montgomery schedule.

A complete end-to-end machine-checked argument still needs the actual C
call-site and memory-layout obligations, canonicalization and coordinate
conversion proofs, the zero-inversion and infinity substitutions, odd-multiple
table construction and projective blinding invariants, and a formal
C-semantics refinement proof of the arithmetic models. Side-channel testing
and modifications by a final consumer's linker remain separate evidence
requirements.
